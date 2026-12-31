use std::sync::Arc;

use poem::http::{HeaderValue, Method, StatusCode, header};
use poem::session::{Session, SessionStatus};
use poem::web::cookie::CookieJar;
use poem::web::{Data, FromRequest};
use poem::{Endpoint, IntoResponse, Middleware, Request, Response};
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::AuthResult;
use warpgate_common::{Secret, TargetId, UserId};
use warpgate_common_http::auth::{UnauthenticatedRequestContext, clear_session_auth_time};
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_common_http::ticket_query::without_ticket_query_param;
use warpgate_common_http::{
    SessionAuthorization, WARPGATE_AUTH_SCHEME, X_WARPGATE_TICKET, authorization_token,
    is_same_authority_location,
};
use warpgate_core::{
    ValidatedTicket, session_user_still_admitted, ticket_session_still_grants, validate_ticket,
};
use warpgate_db_entities::Ticket;

use crate::api::common::end_login_everywhere;
use crate::catchall::ticket_target_served_on_host;
use crate::common::{SessionExt, SessionRotation, get_auth_state_for_request, storage_session_id};
use crate::session::SessionStore;
use crate::step_up::StepUpSessionExt;

/// Request-data marker for a header-borne ticket: the request runs on a
/// detached session that is never stored, so the user session registered for
/// it is kept alive by the node's `SessionStore` entry rather than by a
/// stored cookie.
#[derive(Clone, Copy)]
pub struct TemporaryTicketSession;

/// What consecutive header-ticket requests are recognised by. The database id
/// distinguishes separate tickets issued to the same user for the same target
/// without keeping the secret around to key on.
pub type TicketSessionKey = (UserId, TargetId, Option<Uuid>);

/// The ticket identity of a request that carries a header-borne ticket, or
/// `None` for anything cookie-backed.
pub fn ticket_session_key(req: &Request, session: &Session) -> Option<TicketSessionKey> {
    req.data::<TemporaryTicketSession>()?;
    match session.get_auth()? {
        SessionAuthorization::Ticket {
            user_id,
            target_id,
            ticket_id,
            ..
        } => Some((user_id, target_id, ticket_id)),
        SessionAuthorization::User { .. } => None,
    }
}

pub struct TicketMiddleware {}

impl TicketMiddleware {
    pub const fn new() -> Self {
        Self {}
    }
}

pub struct TicketMiddlewareEndpoint<E: Endpoint> {
    inner: E,
}

impl<E: Endpoint> Middleware<E> for TicketMiddleware {
    type Output = TicketMiddlewareEndpoint<E>;

    fn transform(&self, inner: E) -> Self::Output {
        TicketMiddlewareEndpoint { inner }
    }
}

/// True when a request that carries a ticket in its query should be answered with a redirect to the same address without the
/// ticket, rather than served at the ticket-bearing address.
///
/// Only a browser's top-level page load qualifies: a `GET` that says so
/// explicitly with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`
/// and is not a protocol upgrade.
/// A client that does not send those headers (curl, scripts, older browsers)
/// keeps being served directly, since it may not carry the session cookie
/// across a redirect and would arrive unauthenticated; a framed page
/// (`Sec-Fetch-Dest: iframe`) may have its cookie blocked as a third-party
/// one; any other method would lose its body or change method; a websocket
/// upgrade cannot be redirected.
///
/// The redirect must also lead back to this origin (see
/// [`is_same_authority_location`]); anything else is served in place. The path
/// is used exactly as it arrived, never percent-decoded.
fn should_redirect_to_clean_address(req: &Request) -> bool {
    let header_is = |name: &str, expected: &str| {
        req.headers()
            .get(name)
            .is_some_and(|value| value == expected)
    };
    req.method() == Method::GET
        && header_is("sec-fetch-mode", "navigate")
        && header_is("sec-fetch-dest", "document")
        && !req.headers().contains_key(header::UPGRADE)
        && is_same_authority_location(req.original_uri().path().as_bytes())
}

/// Stops the browser sending the address of the page this response belongs
/// to, which carries a ticket, as the `Referer` of the requests it makes.
fn with_no_referrer(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

/// A `303 See Other` to the request's own path and query without the
/// `warpgate-ticket` parameter. The ticket has been spent into the session,
/// which the session middleware persists on this response, so the browser
/// arrives at the clean address already authenticated, and the ticket leaves
/// its address bar, its history and the page the target serves.
fn clean_address_redirect(req: &Request) -> Response {
    let location = req.original_uri().path_and_query().map_or_else(
        || "/".to_owned(),
        |path| without_ticket_query_param(path.as_str()),
    );
    with_no_referrer(
        Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, location)
            .finish(),
    )
}

/// True when the session already belongs to someone other than the user the
/// ticket was issued to: a signed-in user session, or a session that another
/// ticket started. A ticket session that names no one (the nil user) belongs
/// to nobody and is not protected. A session for the same user is not matched,
/// so that case behaves as it always has.
fn ticket_belongs_to_another_user(
    current: Option<&SessionAuthorization>,
    ticket_user_id: UserId,
) -> bool {
    matches!(
        current,
        Some(
            SessionAuthorization::User { user_id, .. }
                | SessionAuthorization::Ticket { user_id, .. }
        ) if !user_id.0.is_nil() && *user_id != ticket_user_id
    )
}

/// What a stored session's authorization asks of the per-request re-check.
#[derive(Debug, PartialEq, Eq)]
enum SessionRecheck {
    /// A signed-in user session: only the user is re-checked.
    User { user_id: UserId },
    /// A ticket session that records no ticket id, or names no user (nil user
    /// id). Only an older version stored these: nothing can vouch for them, so
    /// they count as ended.
    NoTicketId,
    /// A ticket session to check against this ticket and its user.
    Check { ticket_id: Uuid, user_id: UserId },
}

fn session_to_recheck(auth: &SessionAuthorization) -> SessionRecheck {
    match auth {
        SessionAuthorization::Ticket { user_id, .. } if user_id.0.is_nil() => {
            SessionRecheck::NoTicketId
        }
        SessionAuthorization::Ticket {
            user_id,
            ticket_id: Some(ticket_id),
            ..
        } => SessionRecheck::Check {
            ticket_id: *ticket_id,
            user_id: *user_id,
        },
        SessionAuthorization::Ticket {
            ticket_id: None, ..
        } => SessionRecheck::NoTicketId,
        SessionAuthorization::User { user_id, .. } => SessionRecheck::User { user_id: *user_id },
    }
}

/// True when a sign-in that is still under way on the session (for example a
/// password accepted and a second factor awaited) is for someone other than
/// the user the ticket was issued to. Such a session has no authorization yet,
/// so [`ticket_belongs_to_another_user`] cannot see it. `pending_user_id` is
/// `None` when no sign-in is under way, and the nil id names no one.
fn pending_login_belongs_to_another_user(
    pending_user_id: Option<UserId>,
    ticket_user_id: UserId,
) -> bool {
    matches!(pending_user_id, Some(id) if !id.0.is_nil() && id != ticket_user_id)
}

/// The user a sign-in that is still under way on this session is for, if any.
/// A sign-in that has been rejected can never complete and counts as none.
async fn pending_login_user_id(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
) -> poem::Result<Option<UserId>> {
    let Some(state) = get_auth_state_for_request(req, ctx).await? else {
        return Ok(None);
    };
    let state = state.lock().await;
    Ok(if matches!(state.verify(), AuthResult::Rejected) {
        None
    } else {
        Some(state.user_info().id)
    })
}

#[derive(Deserialize)]
struct QueryParams {
    #[serde(rename = "warpgate-ticket")]
    ticket: Option<String>,
}

impl<E: Endpoint> Endpoint for TicketMiddlewareEndpoint<E> {
    type Output = Response;

    async fn call(&self, mut req: Request) -> poem::Result<Self::Output> {
        let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
            .await?
            .clone();

        let params: QueryParams = req.params()?;
        // A ticket in the query sits in the page's address, where the browser
        // would otherwise keep it and send it on.
        let ticket_in_address = params.ticket.is_some();
        let header_ticket = authorization_token(&req, WARPGATE_AUTH_SCHEME)
            .or_else(|| {
                req.headers()
                    .get(&X_WARPGATE_TICKET)
                    .and_then(|value| value.to_str().ok())
            })
            .map(str::to_owned);
        let session_is_temporary = header_ticket.is_some();
        let ticket_value = header_ticket.or(params.ticket);

        if session_is_temporary {
            // ticket/token requests get a fake temp session
            // which is never persisted into the store
            req.extensions_mut().insert(Session::default());
            req.set_data(TemporaryTicketSession);
        }
        let session = <&Session>::from_request_without_body(&req).await?.clone();
        let mut rotation = None;

        // A browser session lasts as long as its user may sign in from where
        // the request comes from, and a ticket-started one also as long as
        // the ticket grants its target: once the ticket is deleted or expired,
        // the role access it was auto-approved on is gone, or the user is gone
        // or outside their allowed IP ranges, the session ends as at
        // logout and the request carries on anonymous on a fresh session,
        // with any ticket presented with it judged on its own. Automatic
        // lockouts and address blocks do not end a live session.
        if !session_is_temporary && let Some(auth) = session.get_auth() {
            let db = &ctx.services().db;
            let user_to_vet = match session_to_recheck(&auth) {
                SessionRecheck::User { user_id } => Some(user_id),
                SessionRecheck::NoTicketId => None,
                SessionRecheck::Check { ticket_id, user_id } => {
                    ticket_session_still_grants(db, ticket_id, user_id)
                        .await?
                        .then_some(user_id)
                }
            };
            let ended = match user_to_vet {
                Some(user_id) => {
                    let client_ip = get_client_ip_addr(&req, ctx.services()).await;
                    !session_user_still_admitted(db, user_id, client_ip).await?
                }
                None => true,
            };
            if ended && session.get_bound_auth().is_some() {
                // A target-host session that also carries an authorization
                // (only an older version wrote one into it) still shares its
                // user session: only this browser session ends.
                session.purge();
            } else if ended {
                // As the step-up does: the login is ended, then the browser
                // session is cleared rather than purged, because a purged
                // session ignores every later write in this request.
                let session_store =
                    Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(&req).await?;
                let keep = storage_session_id(<&CookieJar>::from_request_without_body(&req).await?);
                // An error is logged there.
                let _ = end_login_everywhere(
                    &session,
                    keep.as_deref(),
                    session_store.0,
                    ctx.services(),
                )
                .await;
                session.clear();
            }
        } else if !session_is_temporary && let Some(bound) = session.get_bound_auth() {
            // A target-host session is re-checked by its user the same way,
            // but it shares its user session with the control plane and
            // every other bound host: only this host's browser session is
            // dropped, and the login goes on (it is re-checked there too).
            let client_ip = get_client_ip_addr(&req, ctx.services()).await;
            if !session_user_still_admitted(&ctx.services().db, bound.user_id, client_ip).await? {
                session.purge();
            }
        }

        if let Some(ticket) = ticket_value
            // A purged session ignores every later write, so a ticket
            // presented with it could not start a session: it is not spent.
            && session.status() != SessionStatus::Purged
        {
            let ticket_secret = Secret::new(ticket);

            let presented_owner =
                Ticket::owner_for_secret(&ctx.services().db, &ticket_secret).await?;
            let presented = presented_owner.map(|(ticket_id, _)| ticket_id);
            if presented_owner.is_none() {
                // The fact only: the secret is never logged.
                warn!("Ticket not found");
            }

            // A ticket issued to a different user than the one this browser
            // session belongs to (signed in, started by another ticket, or
            // part-way through signing in) is ignored: the session is kept and
            // no use is spent. Nothing about the request tells it apart from
            // one that presents an unknown ticket, so the answer does not
            // confirm that the ticket exists.
            //
            // The same lookups run whether the ticket is unknown or belongs to
            // another user (the owner lookup above, then the part-way login
            // check), and neither goes on to the sign-in checks, so the two
            // take the same steps and the same time.
            let pending = if session_is_temporary {
                None
            } else {
                pending_login_user_id(&req, &ctx).await?
            };
            let belongs_to_another_user = match presented_owner {
                Some((ticket_id, ticket_user_id)) if !session_is_temporary => {
                    // A target-host session belongs to its bound user.
                    let current = session.get_auth().or_else(|| {
                        session
                            .get_bound_auth()
                            .map(|bound| bound.as_session_authorization())
                    });
                    let other = ticket_belongs_to_another_user(current.as_ref(), ticket_user_id)
                        || pending_login_belongs_to_another_user(pending, ticket_user_id);
                    if other {
                        warn!(%ticket_id, "Ticket belongs to a different user than this session, ignoring it");
                    }
                    other
                }
                _ => false,
            };

            // Do not re-spend the ticket if it has authenticated the current session already
            let already_this_ticket = matches!(
                (session.get_auth(), presented),
                (
                    Some(SessionAuthorization::Ticket {
                        ticket_id: Some(session_ticket),
                        ..
                    }),
                    Some(presented),
                ) if session_ticket == presented
            );

            // A target-host session never takes a ticket's authorization,
            // its own user's included: one written beside the bound one would
            // make the session's sign-out and expiry end the user session it
            // shares with the control plane. The ticket is not spent.
            let bound_session = session.get_bound_auth().is_some();

            if presented_owner.is_some()
                && !already_this_ticket
                && !belongs_to_another_user
                && !bound_session
            {
                let client_ip = get_client_ip_addr(&req, ctx.services()).await;
                let validated = validate_ticket(
                    &ctx.services().db,
                    &ctx.services().login_protection,
                    &ticket_secret,
                    client_ip,
                    crate::common::PROTOCOL_NAME,
                    &ctx.services().post_quantum_policy().await?,
                )
                .await?;
                // The host check runs before the spend: a ticket presented
                // on a host its target is not served on (or whose binding is
                // refused) keeps its use and starts no session.
                let validated = match validated {
                    Some(validated)
                        if ticket_served_on_request_host(&req, &ctx, &validated).await =>
                    {
                        Some(validated)
                    }
                    _ => None,
                };
                let authorization = match validated {
                    Some(validated) => validated.spend(&ctx.services().db).await?,
                    None => None,
                };
                if let Some(authorization) = authorization {
                    // Using a ticket signs the session in anew: its lifetime
                    // counts from now.
                    crate::session_storage::forget_signed_in(&session);
                    session.set_auth(SessionAuthorization::Ticket {
                        user_id: authorization.user_info().id,
                        username: authorization.user_info().username.clone(),
                        target_id: authorization.target().id,
                        ticket_id: authorization.ticket_id(),
                    });
                    // A ticket session is not a sign-in: no freshness from an
                    // earlier user sign-in stays in it.
                    session.clear_last_sso_at();
                    clear_session_auth_time(&session);
                    if !session_is_temporary {
                        rotation = SessionRotation::for_request(&req).await?;
                    }
                }
            }
        }

        // A header ticket takes precedence over a query one and never sits in
        // an address, so only a query ticket is redirected away. This holds
        // whether or not the ticket authenticated: a ticket that did not
        // (unknown, expired, used up, or issued to another user) is answered
        // the same way for each of those, and its address leaves the browser's
        // history too.
        if ticket_in_address && !session_is_temporary && should_redirect_to_clean_address(&req) {
            let response = clean_address_redirect(&req);
            // Nothing is proxied on this path, so a rotated id is written
            // back by the session middleware on this very response.
            apply_session_rotation(rotation, &session).await;
            return Ok(response);
        }

        let result = self.inner.call(req).await;

        // Rotating deletes the stored row until the session middleware writes
        // the new one, so doing it before the inner call would leave the user
        // session unbacked (and reapable) for the length of a proxied request.
        // It runs on error too: the ticket is spent and its grant is in the
        // session either way.
        apply_session_rotation(rotation, &session).await;

        let response = result?.into_response();
        Ok(if ticket_in_address {
            with_no_referrer(response)
        } else {
            response
        })
    }
}

/// Whether the ticket's target is served on this request's host, as the
/// catchall judges a ticket session's requests
/// ([`ticket_target_served_on_host`]). A binding that check refuses with an
/// error is refused here too (fail closed), so no use is spent on it.
async fn ticket_served_on_request_host(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    ticket: &ValidatedTicket,
) -> bool {
    let request_host = ctx.trusted_host_header(req);
    match ticket_target_served_on_host(ctx.services(), ticket.target(), request_host.as_deref())
        .await
    {
        Ok(true) => true,
        Ok(false) => {
            warn!(ticket_id = %ticket.id(), "Ticket presented on a host its target is not served on, ignoring it");
            false
        }
        Err(error) => {
            warn!(ticket_id = %ticket.id(), %error, "Ticket target's host binding is refused, ignoring the ticket");
            false
        }
    }
}

/// Rotates the session id once a ticket has authenticated a stored session.
/// A rotation that fails purges the session rather than keep the old id.
async fn apply_session_rotation(rotation: Option<SessionRotation>, session: &Session) {
    if let Some(rotation) = rotation
        && session.status() != SessionStatus::Purged
        && let Err(error) = rotation.apply(session).await
    {
        warn!(%error, "Could not rotate the session id after ticket auth");
        session.purge();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_auth(user_id: UserId) -> SessionAuthorization {
        SessionAuthorization::User {
            user_id,
            username: "someone".into(),
        }
    }

    /// A signed-in user session is kept when the ticket belongs to a different user.
    #[test]
    fn a_ticket_for_another_user_does_not_replace_a_user_session() {
        let me = UserId(Uuid::new_v4());
        let other = UserId(Uuid::new_v4());
        assert!(ticket_belongs_to_another_user(Some(&user_auth(me)), other));
    }

    fn ticket_auth(user_id: UserId) -> SessionAuthorization {
        SessionAuthorization::Ticket {
            user_id,
            username: "t".into(),
            target_id: TargetId(Uuid::new_v4()),
            ticket_id: Some(Uuid::new_v4()),
        }
    }

    /// A session that another ticket started is kept too.
    #[test]
    fn a_ticket_for_another_user_does_not_replace_a_ticket_session() {
        let me = UserId(Uuid::new_v4());
        let other = UserId(Uuid::new_v4());
        assert!(ticket_belongs_to_another_user(
            Some(&ticket_auth(me)),
            other
        ));
    }

    /// The same user's ticket, no session, and a ticket session that names no
    /// one are all handled as before.
    #[test]
    fn other_sessions_do_not_block_a_ticket() {
        let me = UserId(Uuid::new_v4());
        assert!(!ticket_belongs_to_another_user(Some(&user_auth(me)), me));
        assert!(!ticket_belongs_to_another_user(Some(&ticket_auth(me)), me));
        assert!(!ticket_belongs_to_another_user(None, me));
        assert!(!ticket_belongs_to_another_user(
            Some(&ticket_auth(UserId(Uuid::nil()))),
            me
        ));
    }

    /// A ticket session that names a user is re-checked against its ticket
    /// and user, a user login against its user only; a nil user id on a
    /// ticket session (the reserved public name) has no one to check.
    #[test]
    fn only_a_ticket_session_naming_a_user_is_rechecked() {
        let ticket_id = Uuid::new_v4();
        let ticket = |user_id: UserId, username: &str, ticket_id: Option<Uuid>| {
            SessionAuthorization::Ticket {
                user_id,
                username: username.into(),
                target_id: TargetId(Uuid::new_v4()),
                ticket_id,
            }
        };
        let user = UserId(Uuid::new_v4());
        assert_eq!(
            session_to_recheck(&ticket(user, "alice", Some(ticket_id))),
            SessionRecheck::Check {
                ticket_id,
                user_id: user
            }
        );
        assert_eq!(
            session_to_recheck(&ticket(UserId(Uuid::nil()), "alice", Some(ticket_id))),
            SessionRecheck::NoTicketId
        );
        assert_eq!(
            session_to_recheck(&ticket(UserId(Uuid::nil()), "alice", None)),
            SessionRecheck::NoTicketId
        );
        // A real user may be named like the synthetic public user.
        assert_eq!(
            session_to_recheck(&ticket(user, "<public>", Some(ticket_id))),
            SessionRecheck::Check {
                ticket_id,
                user_id: user
            }
        );
        // Stored without a ticket id: counts as ended.
        assert_eq!(
            session_to_recheck(&ticket(user, "alice", None)),
            SessionRecheck::NoTicketId
        );
        assert_eq!(
            session_to_recheck(&user_auth(user)),
            SessionRecheck::User { user_id: user }
        );
    }

    /// A sign-in under way for someone else keeps the session from being
    /// taken over by a ticket for a different user; one for the ticket's own
    /// user, none at all, and a nil user id do not.
    #[test]
    fn a_sign_in_under_way_is_kept_from_another_users_ticket() {
        let me = UserId(Uuid::new_v4());
        let other = UserId(Uuid::new_v4());
        assert!(pending_login_belongs_to_another_user(Some(me), other));
        assert!(!pending_login_belongs_to_another_user(Some(me), me));
        assert!(!pending_login_belongs_to_another_user(None, me));
        assert!(!pending_login_belongs_to_another_user(
            Some(UserId(Uuid::nil())),
            me
        ));
    }

    const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

    /// A request as the server builds it. poem's `RequestBuilder` leaves
    /// `original_uri` at `/` whatever the URI, and the redirect reads
    /// `original_uri`.
    fn served_request(method: Method, uri: &str, headers: &[(&str, &str)]) -> Request {
        let mut builder = poem::http::Request::builder().method(method).uri(uri);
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
        // Positive control: the address under test is the one the code reads.
        assert_eq!(req.original_uri().to_string(), uri);
        req
    }

    fn request(method: Method, headers: &[(&str, &str)]) -> Request {
        served_request(
            method,
            "/app?a=1&warpgate-ticket=s3cr3t-ticket-value&b=two%20words",
            headers,
        )
    }

    const PAGE_LOAD: &[(&str, &str)] = &[
        ("accept", BROWSER_ACCEPT),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
    ];

    /// A browser's top-level page load, which says so with `Sec-Fetch-Mode:
    /// navigate` and `Sec-Fetch-Dest: document`, is redirected to the clean
    /// address.
    #[test]
    fn a_page_load_is_redirected_to_the_clean_address() {
        let req = request(Method::GET, PAGE_LOAD);
        assert!(should_redirect_to_clean_address(&req));
    }

    /// A page load whose path a browser would read as another host (`//` or
    /// `/\` at the start) is never redirected: served in place, it cannot
    /// send the visitor off-site. An encoded slash or backslash stays a path
    /// segment on this origin, since the path is never decoded, and is
    /// redirected with the path unchanged.
    #[test]
    fn a_path_naming_another_host_is_not_redirected() {
        for path in [
            "//evil.example/?warpgate-ticket=s",
            "//evil.example/x?a=1&warpgate-ticket=s",
            "///evil.example/?warpgate-ticket=s",
            "/\\evil.example/?warpgate-ticket=s",
            "/\\/evil.example/?warpgate-ticket=s",
        ] {
            let req = served_request(Method::GET, path, PAGE_LOAD);
            assert!(!should_redirect_to_clean_address(&req), "{path}");
        }

        for (path, location) in [
            ("/%2Fevil.example/?warpgate-ticket=s", "/%2Fevil.example/"),
            ("/%5Cevil.example/?warpgate-ticket=s", "/%5Cevil.example/"),
            (
                "/%2f%2fevil.example/?warpgate-ticket=s",
                "/%2f%2fevil.example/",
            ),
        ] {
            let req = served_request(Method::GET, path, PAGE_LOAD);
            assert!(should_redirect_to_clean_address(&req), "{path}");
            assert_eq!(
                clean_address_redirect(&req)
                    .headers()
                    .get(header::LOCATION)
                    .unwrap(),
                location
            );
        }
    }

    /// Anything that is not an explicit page load is served where it is: a
    /// client that sends no `Sec-Fetch-Mode` (curl, scripts), a fetch from a
    /// page, a form post, and a websocket upgrade.
    #[test]
    fn other_requests_are_not_redirected() {
        for (method, headers) in [
            (Method::GET, &[("accept", BROWSER_ACCEPT)][..]),
            (Method::GET, &[("accept", "*/*")]),
            (
                Method::GET,
                &[("accept", BROWSER_ACCEPT), ("sec-fetch-mode", "navigate")],
            ),
            (
                Method::GET,
                &[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "iframe")],
            ),
            (
                Method::GET,
                &[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "frame")],
            ),
            (Method::GET, &[("sec-fetch-dest", "document")]),
            (Method::GET, &[("sec-fetch-mode", "cors")]),
            (Method::GET, &[("sec-fetch-mode", "no-cors")]),
            (Method::POST, PAGE_LOAD),
            (Method::HEAD, PAGE_LOAD),
            (
                Method::GET,
                &[
                    ("sec-fetch-mode", "navigate"),
                    ("sec-fetch-dest", "document"),
                    ("connection", "upgrade"),
                    ("upgrade", "websocket"),
                ],
            ),
            (
                Method::GET,
                &[("sec-fetch-mode", "websocket"), ("upgrade", "websocket")],
            ),
        ] {
            let req = request(method.clone(), headers);
            assert!(
                !should_redirect_to_clean_address(&req),
                "{method} {headers:?}"
            );
        }
    }

    /// The redirect is a `303` to the same path and query without the ticket,
    /// the other parameters kept exactly, and tells the browser to send no
    /// `Referer` from the ticket-bearing address.
    #[test]
    fn the_redirect_leads_to_the_clean_address_without_a_referer() {
        let req = request(Method::GET, &[("sec-fetch-mode", "navigate")]);
        let resp = clean_address_redirect(&req);
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            "/app?a=1&b=two%20words"
        );
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );

        let only_ticket = served_request(Method::GET, "/?warpgate-ticket=s3cr3t-ticket-value", &[]);
        assert_eq!(
            clean_address_redirect(&only_ticket)
                .headers()
                .get(header::LOCATION)
                .unwrap(),
            "/"
        );
    }

    /// A response served at a ticket-bearing address tells the browser to send
    /// no `Referer` from it, replacing any policy the target set.
    #[test]
    fn a_response_at_a_ticket_address_sends_no_referer() {
        let resp = with_no_referrer(
            Response::builder()
                .header(header::REFERRER_POLICY, "unsafe-url")
                .finish(),
        );
        let values: Vec<_> = resp
            .headers()
            .get_all(header::REFERRER_POLICY)
            .iter()
            .collect();
        assert_eq!(values, ["no-referrer"]);
    }

    #[test]
    fn temporary_ticket_sessions_are_keyed_by_ticket_id() {
        let user_id = UserId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        let first_ticket_id = Uuid::new_v4();
        let second_ticket_id = Uuid::new_v4();
        let mut req = Request::builder().finish();
        req.set_data(TemporaryTicketSession);
        let session = Session::default();
        session.set_auth(SessionAuthorization::Ticket {
            user_id,
            username: "alice".into(),
            target_id,
            ticket_id: Some(first_ticket_id),
        });
        let first_key = ticket_session_key(&req, &session);

        session.set_auth(SessionAuthorization::Ticket {
            user_id,
            username: "alice".into(),
            target_id,
            ticket_id: Some(second_ticket_id),
        });

        assert_ne!(first_key, ticket_session_key(&req, &session));
    }

    mod on_a_stored_session {
        //! The middleware over a real database: what a ticket link does to the
        //! browser session it is opened in.
        use poem::session::{CookieConfig, ServerSession};
        use poem::test::TestClient;
        use poem::{EndpointExt, Route, get, handler};
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait};
        use time::OffsetDateTime;
        use warpgate_common::helpers::hash::hash_secret;
        use warpgate_common::{RoleId, UserSessionId};
        use warpgate_db_entities::Target::TargetKind;
        use warpgate_db_entities::{Role, Target, TargetRoleAssignment, UserRoleAssignment};

        use super::*;
        use crate::session_storage::SharedSessionStorage;
        use crate::test_db::{
            insert_open_user_session, insert_user, memory_db, services, user_session_open,
        };

        const SECRET: &str = "t1cket-for-session-check";

        /// Who the request runs as, how, and whether the session still holds
        /// a sign-in time.
        #[handler]
        fn who(session: &Session) -> String {
            let stamps =
                session.get_last_sso_at().is_some() || session.get::<u64>("auth_time").is_some();
            match session.get_auth() {
                Some(SessionAuthorization::Ticket { username, .. }) => {
                    format!("ticket {username} stamps={stamps}")
                }
                Some(SessionAuthorization::User { username, .. }) => {
                    format!("user {username} stamps={stamps}")
                }
                None => "nobody".into(),
            }
        }

        /// A two-use ticket for `user_id` to a new HTTP target.
        async fn seed_ticket(db: &DatabaseConnection, user_id: UserId) -> Ticket::Model {
            let target_id = TargetId(Uuid::new_v4());
            Target::ActiveModel {
                id: Set(target_id),
                name: Set("app".into()),
                description: Set(String::new()),
                kind: Set(TargetKind::Http),
                options: Set(serde_json::json!({"http": {"url": "http://h"}})),
                rate_limit_bytes_per_second: Set(None),
                group_id: Set(None),
                ticket_max_duration_seconds: Set(None),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                ticket_max_uses: Set(None),
                require_approval: Set(false),
                provider: Set(None),
                creator_user_id: Set(None),
            }
            .insert(db)
            .await
            .unwrap();
            Ticket::ActiveModel {
                id: Set(Uuid::new_v4()),
                secret_hash: Set(hash_secret(SECRET)),
                user_id: Set(user_id),
                description: Set(String::new()),
                target_id: Set(target_id),
                uses_left: Set(Some(2)),
                origin: Set(Ticket::TicketOrigin::AdminIssued),
                expiry: Set(None),
                created: Set(time::OffsetDateTime::now_utc()),
            }
            .insert(db)
            .await
            .unwrap()
        }

        async fn uses_left(db: &DatabaseConnection, ticket: &Ticket::Model) -> Option<i16> {
            Ticket::Entity::find_by_id(ticket.id)
                .one(db)
                .await
                .unwrap()
                .unwrap()
                .uses_left
        }

        /// Sends one request on a session that already has `auth` and the
        /// stamps of a sign-in, with the ticket in the query if `ticket`.
        async fn visit(
            db: &DatabaseConnection,
            auth: SessionAuthorization,
            ticket: bool,
        ) -> String {
            visit_in(db, auth, ticket, None).await
        }

        /// [`visit`], in a browser session of this user session.
        async fn visit_in(
            db: &DatabaseConnection,
            auth: SessionAuthorization,
            ticket: bool,
            user_session: Option<UserSessionId>,
        ) -> String {
            let services = services(db.clone()).await;
            // The ticket's target has no hostname of its own.
            services
                .config
                .lock()
                .await
                .store
                .http
                .serve_unbound_http_targets = true;
            let ctx = UnauthenticatedRequestContext::new(services).await;
            let storage = SharedSessionStorage::new(db.clone());
            let cli = TestClient::new(
                Route::new()
                    .at("/page", get(who))
                    .with(TicketMiddleware::new())
                    .around(move |ep, req| {
                        let auth = auth.clone();
                        async move {
                            let session = req.extensions().get::<Session>().expect("session");
                            session.set_auth(auth);
                            session.set_last_sso_at(time::OffsetDateTime::now_utc());
                            session.set("auth_time", 900u64);
                            if let Some(id) = user_session {
                                session.set(crate::session::SESSION_ID_SESSION_KEY, id);
                            }
                            ep.call(req).await
                        }
                    })
                    .data(crate::session::SessionStore::new())
                    .data(ctx)
                    .data(storage.clone())
                    .with(ServerSession::new(CookieConfig::default(), storage)),
            );
            let mut request = cli.get("/page");
            if ticket {
                request = request.query("warpgate-ticket", &SECRET);
            }
            let response = request.send().await;
            response.assert_status_is_ok();
            response.0.into_body().into_string().await.unwrap()
        }

        fn signed_in(user_id: UserId, username: &str) -> SessionAuthorization {
            SessionAuthorization::User {
                user_id,
                username: username.into(),
            }
        }

        /// The user's own ticket makes their session a ticket session, which
        /// keeps no sign-in time.
        #[tokio::test]
        async fn a_ticket_replacing_a_user_session_clears_its_sign_in_times() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            let ticket = seed_ticket(&db, alice).await;

            let auth = signed_in(alice, "alice");
            assert_eq!(
                visit(&db, auth.clone(), false).await,
                "user alice stamps=true"
            );
            assert_eq!(visit(&db, auth, true).await, "ticket alice stamps=false");
            assert_eq!(uses_left(&db, &ticket).await, Some(1));
        }

        /// Another user's ticket leaves the session as it was and keeps its
        /// uses.
        #[tokio::test]
        async fn another_users_ticket_changes_nothing() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            let bob = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            insert_user(&db, bob, "bob").await;
            let ticket = seed_ticket(&db, bob).await;

            assert_eq!(
                visit(&db, signed_in(alice, "alice"), true).await,
                "user alice stamps=true"
            );
            assert_eq!(uses_left(&db, &ticket).await, Some(2));
        }

        /// A session a ticket started is served while the ticket exists and
        /// has not expired, uses left or not, and is anonymous after that.
        #[tokio::test]
        async fn a_ticket_session_is_anonymous_once_its_ticket_ends() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            let ticket = seed_ticket(&db, alice).await;
            let auth = SessionAuthorization::Ticket {
                user_id: alice,
                username: "alice".into(),
                target_id: ticket.target_id,
                ticket_id: Some(ticket.id),
            };

            let mut row: Ticket::ActiveModel = ticket.into();
            row.uses_left = Set(Some(0));
            let ticket = row.update(&db).await.unwrap();
            assert_eq!(
                visit(&db, auth.clone(), false).await,
                "ticket alice stamps=true"
            );

            let mut row: Ticket::ActiveModel = ticket.clone().into();
            row.expiry = Set(Some(OffsetDateTime::now_utc() - time::Duration::hours(1)));
            row.update(&db).await.unwrap();
            assert_eq!(visit(&db, auth.clone(), false).await, "nobody");

            Ticket::Entity::delete_by_id(ticket.id)
                .exec(&db)
                .await
                .unwrap();
            assert_eq!(visit(&db, auth, false).await, "nobody");
        }

        /// A session started by a ticket auto-approved on the user's role
        /// access ends when that access is revoked, its stored login with it;
        /// one started by an
        /// admin-issued ticket does not depend on roles.
        #[tokio::test]
        async fn a_role_access_ticket_session_ends_when_the_role_is_revoked() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            let ticket = seed_ticket(&db, alice).await;
            let role_id = RoleId(Uuid::new_v4());
            Role::ActiveModel {
                id: Set(role_id),
                name: Set("role".into()),
                description: Set(String::new()),
                is_default: Set(false),
                provider: Set(None),
            }
            .insert(&db)
            .await
            .unwrap();
            TargetRoleAssignment::ActiveModel {
                target_id: Set(ticket.target_id),
                role_id: Set(role_id),
            }
            .insert(&db)
            .await
            .unwrap();
            UserRoleAssignment::Entity::idempotent_grant(&db, alice, role_id, None)
                .await
                .unwrap();
            let auth = SessionAuthorization::Ticket {
                user_id: alice,
                username: "alice".into(),
                target_id: ticket.target_id,
                ticket_id: Some(ticket.id),
            };
            let mut row: Ticket::ActiveModel = ticket.into();
            row.origin = Set(Ticket::TicketOrigin::RoleAccess);
            let ticket = row.update(&db).await.unwrap();
            // The user session this browser session belongs to.
            let login = insert_open_user_session(&db, alice).await;
            assert_eq!(
                visit_in(&db, auth.clone(), false, Some(login)).await,
                "ticket alice stamps=true"
            );
            assert!(user_session_open(&db, login).await);

            UserRoleAssignment::Entity::delete_many()
                .exec(&db)
                .await
                .unwrap();
            assert_eq!(
                visit_in(&db, auth.clone(), false, Some(login)).await,
                "nobody"
            );
            assert!(
                !user_session_open(&db, login).await,
                "the stored login ends too"
            );

            let mut row: Ticket::ActiveModel = ticket.into();
            row.origin = Set(Ticket::TicketOrigin::AdminIssued);
            row.update(&db).await.unwrap();
            assert_eq!(visit(&db, auth, false).await, "ticket alice stamps=true");
        }
    }

    mod spend_after_host_check {
        //! A ticket is spent only once its target is known to be served on
        //! the request's host: one presented elsewhere keeps its uses and
        //! starts no session.
        use poem::session::{CookieConfig, ServerSession};
        use poem::test::TestClient;
        use poem::{EndpointExt, Route, get, handler};
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait};
        use warpgate_common::helpers::hash::hash_secret;
        use warpgate_db_entities::Target::TargetKind;
        use warpgate_db_entities::{Target, Ticket};

        use super::*;
        use crate::session_storage::SharedSessionStorage;
        use crate::test_db::{insert_user, memory_db, services};

        const SECRET: &str = "t1cket-for-host-check";

        #[handler]
        fn who(session: &Session) -> String {
            match session.get_auth() {
                Some(SessionAuthorization::Ticket { username, .. }) => username,
                Some(SessionAuthorization::User { username, .. }) => username,
                None => "nobody".into(),
            }
        }

        /// A user, an HTTP target bound to `external_host` and a two-use
        /// ticket for it; returns the ticket id.
        async fn seed(db: &DatabaseConnection, external_host: &str) -> Uuid {
            let user_id = UserId(Uuid::new_v4());
            insert_user(db, user_id, "alice").await;
            let target_id = TargetId(Uuid::new_v4());
            Target::ActiveModel {
                id: Set(target_id),
                name: Set("bound".into()),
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
                provider: Set(None),
                creator_user_id: Set(None),
            }
            .insert(db)
            .await
            .unwrap();
            let ticket_id = Uuid::new_v4();
            Ticket::ActiveModel {
                id: Set(ticket_id),
                secret_hash: Set(hash_secret(SECRET)),
                user_id: Set(user_id),
                description: Set(String::new()),
                target_id: Set(target_id),
                uses_left: Set(Some(2)),
                origin: Set(Ticket::TicketOrigin::AdminIssued),
                expiry: Set(None),
                created: Set(time::OffsetDateTime::now_utc()),
            }
            .insert(db)
            .await
            .unwrap();
            ticket_id
        }

        async fn uses_left(db: &DatabaseConnection, ticket_id: Uuid) -> Option<i16> {
            Ticket::Entity::find_by_id(ticket_id)
                .one(db)
                .await
                .unwrap()
                .unwrap()
                .uses_left
        }

        async fn client(db: &DatabaseConnection) -> TestClient<impl Endpoint> {
            let services = services(db.clone()).await;
            let storage = SharedSessionStorage::new(db.clone());
            services.config.lock().await.store.external_host = Some("warp.example.com".into());
            let ctx = UnauthenticatedRequestContext::new(services).await;
            TestClient::new(
                Route::new()
                    .at("/*", get(who))
                    .with(TicketMiddleware::new())
                    .data(SessionStore::new())
                    .data(ctx)
                    .data(storage.clone())
                    .with(ServerSession::new(CookieConfig::default(), storage)),
            )
        }

        /// Who the request ran as, presenting the ticket in the query or in
        /// the `Authorization` header, on `host`.
        async fn present(cli: &TestClient<impl Endpoint>, host: &str, in_header: bool) -> String {
            let request = if in_header {
                cli.get("/page")
                    .header("authorization", format!("Warpgate {SECRET}"))
            } else {
                cli.get("/page").query("warpgate-ticket", &SECRET)
            };
            let response = request.header("host", host).send().await;
            response.assert_status_is_ok();
            response.0.into_body().into_string().await.unwrap()
        }

        #[tokio::test]
        async fn a_ticket_on_a_wrong_host_keeps_its_uses_and_sets_no_session() {
            let db = memory_db().await;
            let ticket_id = seed(&db, "vm.example.com:3000").await;
            let cli = client(&db).await;
            for host in [
                "warp.example.com",
                "other.example.com",
                "vm.example.com:3001",
            ] {
                for in_header in [false, true] {
                    assert_eq!(
                        present(&cli, host, in_header).await,
                        "nobody",
                        "{host} header={in_header}"
                    );
                    assert_eq!(uses_left(&db, ticket_id).await, Some(2), "{host}");
                }
            }

            // The same ticket on its own host is spent and starts a session.
            assert_eq!(present(&cli, "vm.example.com:3000", true).await, "alice");
            assert_eq!(uses_left(&db, ticket_id).await, Some(1));
        }

        /// A target bound to the control-plane host is refused, so a ticket
        /// presented on that very host is not spent either.
        #[tokio::test]
        async fn a_ticket_on_a_refused_binding_keeps_its_uses_and_sets_no_session() {
            let db = memory_db().await;
            let ticket_id = seed(&db, "warp.example.com:8443").await;
            let cli = client(&db).await;
            for in_header in [false, true] {
                assert_eq!(
                    present(&cli, "warp.example.com:8443", in_header).await,
                    "nobody"
                );
                assert_eq!(uses_left(&db, ticket_id).await, Some(2));
            }
        }
    }

    mod bound_sessions {
        //! A target-host session (bound auth only) through the ticket
        //! middleware over the shared table: it is re-checked by its user, it
        //! takes no ticket, and nothing here ends the user session it shares.
        use poem::session::ServerSession;
        use poem::test::{TestClient, TestResponse};
        use poem::web::Query;
        use poem::{EndpointExt, Route, get, handler};
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait};
        use time::OffsetDateTime;
        use warpgate_common::UserSessionId;
        use warpgate_common::helpers::hash::hash_secret;
        use warpgate_db_entities::{Ticket, User};

        use super::*;
        use crate::common::{
            BoundSessionAuthorization, SESSION_COOKIE_NAME, session_cookie_config,
        };
        use crate::session::SESSION_ID_SESSION_KEY;
        use crate::session_storage::SharedSessionStorage;
        use crate::test_db::{
            browser_session_stored, insert_bound_target, insert_open_user_session, insert_user,
            memory_db, services, user_session_open,
        };

        const HOST: &str = "vm.example.com:3000";
        const B_SECRET: &str = "t1cket-of-another-user";

        #[handler]
        fn who(session: &Session) -> String {
            match (session.get_auth(), session.get_bound_auth()) {
                (Some(auth), _) => format!("auth:{}", auth.user_id()),
                (None, Some(bound)) => format!("bound:{}", bound.user_id),
                (None, None) => "nobody".into(),
            }
        }

        #[derive(Deserialize)]
        struct Seed {
            user: UserId,
            user_session: UserSessionId,
            target: TargetId,
            /// Also a ticket authorization for this ticket id, as an older
            /// version could write into a target-host session.
            ticket: Option<Uuid>,
            /// The control plane's own browser session instead, which backs
            /// the user session too.
            control_plane: Option<bool>,
        }

        #[handler]
        fn seed(session: &Session, Query(seed): Query<Seed>) {
            session.set(SESSION_ID_SESSION_KEY, seed.user_session);
            if seed.control_plane == Some(true) {
                session.set_auth(SessionAuthorization::User {
                    user_id: seed.user,
                    username: "alice".into(),
                });
                return;
            }
            session.set_bound_auth(BoundSessionAuthorization {
                user_id: seed.user,
                username: "alice".into(),
                target_id: seed.target,
                hostname: HOST.into(),
            });
            if let Some(ticket_id) = seed.ticket {
                session.set_auth(SessionAuthorization::Ticket {
                    user_id: seed.user,
                    username: "alice".into(),
                    target_id: seed.target,
                    ticket_id: Some(ticket_id),
                });
            }
        }

        async fn insert_ticket(
            db: &DatabaseConnection,
            user_id: UserId,
            target_id: TargetId,
            secret: &str,
            expiry: Option<OffsetDateTime>,
        ) -> Uuid {
            let ticket_id = Uuid::new_v4();
            Ticket::ActiveModel {
                id: Set(ticket_id),
                secret_hash: Set(hash_secret(secret)),
                user_id: Set(user_id),
                description: Set(String::new()),
                target_id: Set(target_id),
                uses_left: Set(Some(2)),
                origin: Set(Ticket::TicketOrigin::AdminIssued),
                expiry: Set(expiry),
                created: Set(OffsetDateTime::now_utc()),
            }
            .insert(db)
            .await
            .unwrap();
            ticket_id
        }

        async fn set_allowed_ranges(db: &DatabaseConnection, user_id: UserId, range: &str) {
            let mut user: User::ActiveModel = User::Entity::find_by_id(user_id)
                .one(db)
                .await
                .unwrap()
                .unwrap()
                .into();
            user.allowed_ip_ranges = Set(serde_json::json!([range]));
            user.update(db).await.unwrap();
        }

        async fn uses_left(db: &DatabaseConnection, ticket_id: Uuid) -> Option<i16> {
            Ticket::Entity::find_by_id(ticket_id)
                .one(db)
                .await
                .unwrap()
                .unwrap()
                .uses_left
        }

        async fn client(db: &DatabaseConnection) -> TestClient<impl Endpoint> {
            let services = services(db.clone()).await;
            {
                let mut config = services.config.lock().await;
                config.store.external_host = Some("warp.example.com".into());
                config.store.http.client_ip_header = Some("x-test-client-ip".into());
            }
            let ctx = UnauthenticatedRequestContext::new(services).await;
            TestClient::new(
                Route::new()
                    .at("/seed", get(seed))
                    .nest(
                        "/api",
                        poem_openapi::OpenApiService::new(crate::api::auth::Api, "test", "0"),
                    )
                    .at("/*", get(who))
                    .with(TicketMiddleware::new())
                    .data(SessionStore::new())
                    .data(ctx)
                    .with(ServerSession::new(
                        session_cookie_config(),
                        SharedSessionStorage::new(db.clone()),
                    )),
            )
        }

        fn session_cookie(resp: &TestResponse) -> String {
            resp.0
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .filter_map(|value| value.split(';').next())
                .find(|pair| pair.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
                .expect("a session cookie")
                .to_owned()
        }

        /// A target-host session for `user` under the open user session
        /// `user_session`; returns its cookie.
        async fn seed_bound(
            cli: &TestClient<impl Endpoint>,
            user: UserId,
            user_session: UserSessionId,
            target: TargetId,
            ticket: Option<Uuid>,
        ) -> String {
            let mut query =
                format!("/seed?user={user}&user_session={user_session}&target={target}");
            if let Some(ticket) = ticket {
                query.push_str(&format!("&ticket={ticket}"));
            }
            let resp = cli.get(query).header("host", HOST).send().await;
            resp.assert_status_is_ok();
            session_cookie(&resp)
        }

        /// The control plane's browser session for the same sign-in, so the
        /// user session has the backing it has in production.
        async fn seed_control_plane(
            cli: &TestClient<impl Endpoint>,
            user: UserId,
            user_session: UserSessionId,
        ) -> String {
            let query = format!(
                "/seed?user={user}&user_session={user_session}&target={}&control_plane=true",
                Uuid::nil()
            );
            let resp = cli
                .get(query)
                .header("host", "warp.example.com")
                .send()
                .await;
            resp.assert_status_is_ok();
            session_cookie(&resp)
        }

        async fn page(
            cli: &TestClient<impl Endpoint>,
            cookie: &str,
            ticket: Option<&str>,
        ) -> String {
            page_from(cli, cookie, ticket, "198.51.100.7").await
        }

        async fn page_from(
            cli: &TestClient<impl Endpoint>,
            cookie: &str,
            ticket: Option<&str>,
            client_ip: &str,
        ) -> String {
            let mut request = cli
                .get("/page")
                .header("host", HOST)
                .header("cookie", cookie)
                .header("x-test-client-ip", client_ip);
            if let Some(ticket) = ticket {
                request = request.query("warpgate-ticket", &ticket);
            }
            let resp = request.send().await;
            resp.assert_status_is_ok();
            resp.0.into_body().into_string().await.unwrap()
        }

        /// A user whose allowed IP ranges no longer admit the request's
        /// address loses this host's browser session, and only that: the user
        /// session it shares with the control plane stays open.
        #[tokio::test]
        async fn a_bound_session_outside_its_users_ranges_is_dropped_alone() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            let target = insert_bound_target(&db, HOST).await;
            let user_session = insert_open_user_session(&db, alice).await;
            let cli = client(&db).await;
            let control_plane = seed_control_plane(&cli, alice, user_session).await;
            let cookie = seed_bound(&cli, alice, user_session, target, None).await;
            assert_eq!(page(&cli, &cookie, None).await, format!("bound:{alice}"));

            set_allowed_ranges(&db, alice, "203.0.113.0/24").await;

            assert_eq!(page(&cli, &cookie, None).await, "nobody");
            assert!(
                !browser_session_stored(&db, &cookie).await,
                "the target-host session is still stored"
            );
            assert!(
                user_session_open(&db, user_session).await,
                "the shared sign-in was ended"
            );
            assert!(browser_session_stored(&db, &control_plane).await);
        }

        /// The same when the client moves out of the ranges instead: a
        /// target-host session taken to another address ends there, and does
        /// not come back at the allowed one.
        #[tokio::test]
        async fn a_bound_session_used_from_an_address_outside_the_ranges_is_dropped_alone() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            set_allowed_ranges(&db, alice, "198.51.100.0/24").await;
            let target = insert_bound_target(&db, HOST).await;
            let user_session = insert_open_user_session(&db, alice).await;
            let cli = client(&db).await;
            let control_plane = seed_control_plane(&cli, alice, user_session).await;
            let cookie = seed_bound(&cli, alice, user_session, target, None).await;
            assert_eq!(page(&cli, &cookie, None).await, format!("bound:{alice}"));

            assert_eq!(
                page_from(&cli, &cookie, None, "203.0.113.9").await,
                "nobody"
            );
            assert!(!browser_session_stored(&db, &cookie).await);
            assert_eq!(page(&cli, &cookie, None).await, "nobody");
            assert!(
                user_session_open(&db, user_session).await,
                "the shared sign-in was ended"
            );
            assert!(browser_session_stored(&db, &control_plane).await);
        }

        /// A deleted user's target-host session is dropped the same way.
        #[tokio::test]
        async fn a_bound_session_of_a_deleted_user_is_dropped_alone() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            let target = insert_bound_target(&db, HOST).await;
            let user_session = insert_open_user_session(&db, alice).await;
            let cli = client(&db).await;
            let control_plane = seed_control_plane(&cli, alice, user_session).await;
            let cookie = seed_bound(&cli, alice, user_session, target, None).await;
            User::Entity::delete_by_id(alice).exec(&db).await.unwrap();

            assert_eq!(page(&cli, &cookie, None).await, "nobody");
            assert!(!browser_session_stored(&db, &cookie).await);
            assert!(user_session_open(&db, user_session).await);
            assert!(browser_session_stored(&db, &control_plane).await);
        }

        /// Another user's ticket presented with a target-host session is
        /// ignored as it is for any other session of a different user: no
        /// use is spent and the session is unchanged.
        #[tokio::test]
        async fn another_users_ticket_leaves_a_bound_session_alone() {
            let db = memory_db().await;
            let (alice, bob) = (UserId(Uuid::new_v4()), UserId(Uuid::new_v4()));
            insert_user(&db, alice, "alice").await;
            insert_user(&db, bob, "bob").await;
            let target = insert_bound_target(&db, HOST).await;
            let ticket = insert_ticket(&db, bob, target, B_SECRET, None).await;
            let user_session = insert_open_user_session(&db, alice).await;
            let cli = client(&db).await;
            seed_control_plane(&cli, alice, user_session).await;
            let cookie = seed_bound(&cli, alice, user_session, target, None).await;

            assert_eq!(
                page(&cli, &cookie, Some(B_SECRET)).await,
                format!("bound:{alice}")
            );
            assert_eq!(uses_left(&db, ticket).await, Some(2));
            assert_eq!(page(&cli, &cookie, None).await, format!("bound:{alice}"));
        }

        /// The bound user's own ticket is not taken into the session either.
        #[tokio::test]
        async fn a_bound_session_takes_no_ticket_of_its_own_user() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            let target = insert_bound_target(&db, HOST).await;
            let ticket = insert_ticket(&db, alice, target, B_SECRET, None).await;
            let user_session = insert_open_user_session(&db, alice).await;
            let cli = client(&db).await;
            seed_control_plane(&cli, alice, user_session).await;
            let cookie = seed_bound(&cli, alice, user_session, target, None).await;

            assert_eq!(
                page(&cli, &cookie, Some(B_SECRET)).await,
                format!("bound:{alice}")
            );
            assert_eq!(uses_left(&db, ticket).await, Some(2));
            assert_eq!(page(&cli, &cookie, None).await, format!("bound:{alice}"));
        }

        /// A target-host session that also carries a ticket authorization
        /// (as an older version wrote) ends alone when its ticket expires:
        /// the shared sign-in and the control plane's session stay.
        #[tokio::test]
        async fn an_expired_ticket_in_a_bound_session_ends_only_that_session() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            let target = insert_bound_target(&db, HOST).await;
            let expired = OffsetDateTime::now_utc() - time::Duration::hours(1);
            let ticket = insert_ticket(&db, alice, target, B_SECRET, Some(expired)).await;
            let user_session = insert_open_user_session(&db, alice).await;
            let cli = client(&db).await;
            let control_plane = seed_control_plane(&cli, alice, user_session).await;
            let cookie = seed_bound(&cli, alice, user_session, target, Some(ticket)).await;

            assert_eq!(page(&cli, &cookie, None).await, "nobody");
            assert!(!browser_session_stored(&db, &cookie).await);
            assert!(
                user_session_open(&db, user_session).await,
                "the shared sign-in was ended"
            );
            assert!(browser_session_stored(&db, &control_plane).await);
        }

        /// Signing out on a target's host ends only that host's session,
        /// whether or not it also carries an older version's ticket: the
        /// shared sign-in and the control plane's session stay.
        #[tokio::test]
        async fn signing_out_on_a_bound_host_keeps_the_sign_in() {
            for with_ticket in [false, true] {
                let db = memory_db().await;
                let alice = UserId(Uuid::new_v4());
                insert_user(&db, alice, "alice").await;
                let target = insert_bound_target(&db, HOST).await;
                let ticket = if with_ticket {
                    Some(insert_ticket(&db, alice, target, B_SECRET, None).await)
                } else {
                    None
                };
                let user_session = insert_open_user_session(&db, alice).await;
                let cli = client(&db).await;
                let control_plane = seed_control_plane(&cli, alice, user_session).await;
                let cookie = seed_bound(&cli, alice, user_session, target, ticket).await;

                let resp = cli
                    .post("/api/auth/logout")
                    .header("host", HOST)
                    .header("cookie", &cookie)
                    .send()
                    .await;
                assert!(resp.0.status().is_success(), "{}", resp.0.status());
                assert!(!browser_session_stored(&db, &cookie).await);
                assert!(
                    user_session_open(&db, user_session).await,
                    "the shared sign-in was ended, with_ticket: {with_ticket}"
                );
                assert!(browser_session_stored(&db, &control_plane).await);
            }
        }

        /// The control plane's session cookie arriving on a target's host is
        /// not that host's to sign out: the answer is the same, and nothing
        /// ends. Neither does another target's session.
        #[tokio::test]
        async fn signing_out_on_a_bound_host_ignores_other_sessions() {
            let db = memory_db().await;
            let alice = UserId(Uuid::new_v4());
            insert_user(&db, alice, "alice").await;
            insert_bound_target(&db, HOST).await;
            let other = insert_bound_target(&db, "other.example.com:3000").await;
            let user_session = insert_open_user_session(&db, alice).await;
            let cli = client(&db).await;
            let control_plane = seed_control_plane(&cli, alice, user_session).await;
            let elsewhere = seed_bound(&cli, alice, user_session, other, None).await;

            for cookie in [&control_plane, &elsewhere] {
                let resp = cli
                    .post("/api/auth/logout")
                    .header("host", HOST)
                    .header("cookie", cookie)
                    .send()
                    .await;
                assert_eq!(resp.0.status(), poem::http::StatusCode::CREATED);
                assert!(resp.0.headers().get("set-cookie").is_none());
                assert!(browser_session_stored(&db, cookie).await);
            }
            assert!(user_session_open(&db, user_session).await);

            // On the control plane the same cookie does sign out.
            cli.post("/api/auth/logout")
                .header("host", "warp.example.com")
                .header("cookie", &control_plane)
                .send()
                .await
                .assert_status(poem::http::StatusCode::CREATED);
            assert!(!user_session_open(&db, user_session).await);
        }
    }
}
