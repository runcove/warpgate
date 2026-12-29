//! Names under `http.app_domain`, where web apps get their hostnames: which
//! apps exist there is not something a visitor finds out by trying names.
//!
//! A name no target is bound to (an unknown name) takes every step a target
//! the visitor may not use (a private app) takes, and ends on the same page
//! ([`crate::access_page`]). The two share the code that answers them
//! wherever they can, so that a later change to one is a change to both:
//!
//! - [`crate::common::gateway_pages_for`] sends both to sign in through a
//!   handoff ([`crate::handoff`]). The one for an unknown name can never
//!   mint a token, and does not keep the page it was opened for.
//! - Of Warpgate's own routes both serve what a bound host serves
//!   ([`crate::middleware::is_served_on_bound_host`]), and without a session
//!   there only what [`private_app_routes`] answers: the handoff's two routes
//!   and a sign-out that signs nobody out. Everything else is a 404.
//!
//! Which names count is decided from the text of the name alone, before any
//! lookup ([`app_name`]). Targets with `public: true` open for everyone, so
//! they are left out. Without `http.app_domain` nothing here applies.

use std::sync::{Arc, LazyLock, Mutex};

use poem::error::NotFoundError;
use poem::http::{HeaderValue, Method, StatusCode, header};
use poem::session::Session;
use poem::web::Data;
use poem::{Endpoint, FromRequest, IntoResponse, Request, Response};
use warpgate_common::{Target, WarpgateError, is_hostname_label, same_binding_hostname};
use warpgate_common_http::auth::{SessionAuthorization, UnauthenticatedRequestContext};
use warpgate_common_http::{PlainHttpListener, is_cluster_peer_request};
use warpgate_core::live_streams::host_binding;
use warpgate_core::{Services, target_shared_publicly};

use crate::catchall::host_without_default_port;
use crate::common::SessionExt;
use crate::handoff::{BEGIN_PATH, REDEEM_PATH};
use crate::middleware::{request_hostname, target_bound_to_request_host, warpgate_surface_path};

/// `host`, a Host header value, as an app's name under `app_domain`: exactly
/// one label below it, at any port. In lower case, without a trailing dot or
/// a default port, so that one name is one name however it is written.
/// `None` for anything else, and always when `app_domain` is empty.
pub(crate) fn app_name(host: &str, app_domain: &str) -> Option<String> {
    if app_domain.is_empty() {
        return None;
    }
    let hostname = request_hostname(host)?;
    let port = host.strip_prefix(hostname)?;
    let hostname = hostname
        .strip_suffix('.')
        .unwrap_or(hostname)
        .to_ascii_lowercase();
    let label = hostname
        .strip_suffix(&app_domain.to_ascii_lowercase())?
        .strip_suffix('.')?;
    if !is_hostname_label(label) {
        return None;
    }
    let port = if port == ":" { "" } else { port };
    let name = format!("{hostname}{port}");
    Some(
        host_without_default_port(&name)
            .map(str::to_owned)
            .unwrap_or(name),
    )
}

/// [`app_name`] under the configured `http.app_domain`. Warpgate's own hosts
/// are never an app's name.
pub(crate) async fn configured_app_name(services: &Services, host: &str) -> Option<String> {
    let config = services.config.lock().await;
    let name = app_name(host, &config.store.http.app_domain)?;
    let own = [config.external_host_name(), config.control_plane_host()];
    drop(config);
    (!own
        .iter()
        .flatten()
        .any(|own| same_binding_hostname(own, &name)))
    .then_some(name)
}

/// The app's name this request's host is, if it is one. A cluster peer's
/// forwarded request was judged on the node the client reached, and a
/// plain-HTTP loopback listener serves its own hosts only.
pub(crate) async fn request_app_name(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> Option<String> {
    if is_cluster_peer_request(req) || req.data::<PlainHttpListener>().is_some_and(|l| l.0) {
        return None;
    }
    let host = ctx.trusted_host_header(req)?;
    configured_app_name(ctx.services(), &host).await
}

/// What answers on an app's name.
enum AppHost {
    /// A target that is not open to everyone.
    Private(Box<Target>),
    /// No target is bound to the name.
    Unknown,
}

/// What answers on this request's host, or `None` when it is not an app's
/// name or its app is public.
async fn app_host(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> Result<Option<AppHost>, WarpgateError> {
    if request_app_name(ctx, req).await.is_none() {
        return Ok(None);
    }
    Ok(match target_bound_to_request_host(ctx, req).await? {
        None => Some(AppHost::Unknown),
        Some(target) if target_shared_publicly(&target) => None,
        Some(target) => Some(AppHost::Private(Box::new(target))),
    })
}

/// Whether the browser session is one for `target`: from a handoff to it, or
/// from a ticket for it.
pub(crate) fn is_session_for(session: &Session, target: &Target) -> bool {
    if let Some(SessionAuthorization::Ticket { target_id, .. }) = session.get_auth() {
        return target_id == target.id;
    }
    session
        .get_bound_auth()
        .zip(host_binding(&target.options))
        .is_some_and(|(bound, binding)| {
            bound.target_id == target.id && same_binding_hostname(&bound.hostname, &binding)
        })
}

/// Whether an answer that differs from the one on an unknown name may show
/// this request that `target` is bound to its host: always, except on a
/// private app's name to a browser without a session there.
pub(crate) async fn shows_itself_to(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
    target: &Target,
) -> bool {
    request_app_name(ctx, req).await.is_none()
        || target_shared_publicly(target)
        || <&Session>::from_request_without_body(req)
            .await
            .is_ok_and(|session| is_session_for(session, target))
}

/// Answers Warpgate's own routes on a private app's host, for a request
/// without a session there, and on an unknown name, for every request. Runs
/// inside the management scope, which has refused every route such a host
/// does not serve, and inside the origin check; `ep` is the routes.
///
/// Only the handoff's begin and redeem routes reach `ep`: neither the API nor
/// the assets are served on a name just because someone typed it. A sign-out
/// there ends no session, since none belongs to the host.
pub(crate) async fn private_app_routes<E: Endpoint + 'static>(
    ep: Arc<E>,
    req: Request,
) -> poem::Result<Response> {
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req).await?;
    let app = app_host(&ctx, &req).await.map_err(|error| {
        tracing::warn!(%error, "Could not resolve the request host to a target; refusing a management route");
        poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE)
    })?;
    let has_session = match &app {
        None => true,
        Some(AppHost::Unknown) => false,
        Some(AppHost::Private(target)) => {
            is_session_for(<&Session>::from_request_without_body(&req).await?, target)
        }
    };
    let route = warpgate_surface_path(req.original_uri().path());
    if has_session || matches!(route, Some(BEGIN_PATH | REDEEM_PATH)) {
        return Ok(ep.call(req).await?.into_response());
    }
    if route == Some("/api/auth/logout") && req.method() == Method::POST {
        return Ok(signed_out());
    }
    Err(NotFoundError.into())
}

/// The API's answer to a sign-out.
fn signed_out() -> Response {
    Response::builder()
        .status(StatusCode::CREATED)
        .header(
            header::CACHE_CONTROL,
            HeaderValue::from_static("must-revalidate,no-cache,no-store"),
        )
        .finish()
}

/// How often unknown names were opened since the last report, and the first
/// of them.
#[derive(Default)]
struct Openings {
    count: u64,
    example: Option<String>,
}

static OPENINGS: LazyLock<Mutex<Openings>> = LazyLock::new(Mutex::default);

/// The most characters of an unknown name a log line holds.
const LOGGED_NAME_LENGTH: usize = 80;

/// Counts one use of the unknown name `name`, for [`report_openings`].
pub(crate) fn count_opening(name: &str) {
    let mut openings = OPENINGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    openings.count = openings.count.saturating_add(1);
    openings
        .example
        .get_or_insert_with(|| name.chars().take(LOGGED_NAME_LENGTH).collect());
}

/// Logs how often unknown names were used since the last time, in one line
/// however many there were; run with the session sweep, once a minute.
pub(crate) fn report_openings() {
    let openings = std::mem::take(
        &mut *OPENINGS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    if let Some(example) = openings.example {
        tracing::info!(
            count = openings.count,
            ?example,
            "Names under `http.app_domain` were opened that no target is bound to"
        );
    }
}

/// Held by a test from counting to reading the report: the tests of this
/// crate share one count.
#[cfg(test)]
pub(crate) static COUNTING: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_name_is_one_label_under_the_app_domain() {
        let name = |host: &str| app_name(host, "Apps.example.test");
        for (host, expected) in [
            ("shop.apps.example.test", "shop.apps.example.test"),
            ("SHOP.Apps.Example.TEST", "shop.apps.example.test"),
            ("shop.apps.example.test.", "shop.apps.example.test"),
            ("shop.apps.example.test:443", "shop.apps.example.test"),
            ("shop.apps.example.test:", "shop.apps.example.test"),
            ("shop.apps.example.test:8443", "shop.apps.example.test:8443"),
            ("a-3000.apps.example.test", "a-3000.apps.example.test"),
        ] {
            assert_eq!(name(host).as_deref(), Some(expected), "{host}");
        }
        let long = format!("{}.apps.example.test", "a".repeat(64));
        for host in [
            "",
            "apps.example.test",
            ".apps.example.test",
            "a.b.apps.example.test",
            "shopapps.example.test",
            "shop.example.test",
            "shop.apps.example.test.other.test",
            "-shop.apps.example.test",
            "shop-.apps.example.test",
            "sh_op.apps.example.test",
            "*.apps.example.test",
            "%73hop.apps.example.test",
            "user@shop.apps.example.test",
            "shop.apps.example.test:x",
            "shop.apps.example.test..",
            "192.0.2.1",
            "[::1]:443",
            long.as_str(),
        ] {
            assert_eq!(name(host), None, "{host}");
        }
        assert_eq!(app_name("shop.apps.example.test", ""), None);
    }

    /// A flood is one line with a count and one example, not a line each.
    #[test]
    fn a_flood_of_unknown_names_is_one_log_line() {
        let _counting = COUNTING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let long = "x".repeat(300);
        let lines = warpgate_common_http::test_log::logged(|| {
            count_opening(&long);
            for _ in 0..999 {
                count_opening("other.apps.example.test");
            }
            report_openings();
        });
        assert_eq!(lines.matches("no target is bound to").count(), 1, "{lines}");
        assert!(
            !lines.contains(&"x".repeat(LOGGED_NAME_LENGTH + 1)),
            "{lines}"
        );
    }
}
