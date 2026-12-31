//! The sign-out that ends the whole sign-in: this browser's login in
//! Warpgate, on the control plane and on every target's own host, and then the
//! one at the SSO provider.
//!
//! It is an ordinary form post answered with a redirect, so no page script
//! sees the provider's address. It works on the control plane for the
//! browser's own sign-in, and on the own host of a target with
//! `sign_out_return` set, for the sign-in the session there was handed off
//! from (`crate::handoff`). On any other bound host the route does not exist
//! (`ManagementScopeMiddleware`).
//!
//! The Warpgate login ends first. Only then is the provider's address worked
//! out, and whatever goes wrong there leads to the return page, with a marker
//! that says the provider's sign-in goes on.

use std::sync::Arc;
use std::time::Duration;

use poem::Request;
use poem::error::NotFoundError;
use poem::session::Session;
use poem::web::Data;
use poem_openapi::payload::Form;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::warn;
use url::{Origin, Url};
use warpgate_common_http::auth::{AuthenticatedRequestContext, UnauthenticatedRequestContext};
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::{ConfigProvider, Services};
use warpgate_sso::WarpgateIdToken;

use super::common::{
    ProviderSignOut, configured_sign_out_url, end_login_everywhere, local_logout_disabled,
    provider_sign_out,
};
use crate::app_names::is_session_for;
use crate::common::{SessionExt, SsoLoginState, is_ticket_session, storage_session_id};
use crate::middleware::{
    bound_host_origin, sign_out_return_of, stated_own_origin, target_bound_to_request_host,
};
use crate::session::SessionStore;
use crate::session_storage::stored_sso_login;
use crate::step_up::StepUpSessionExt;

pub struct Api;

/// How long the browser waits for the SSO provider to name its sign-out
/// address. The Warpgate login has ended by then.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(5);

/// The control plane's return page when no target's is asked for.
const FRONT_PAGE: &str = "/";

/// Added to the return page when the login came through an SSO provider whose
/// own sign-in was not ended.
const PROVIDER_KEPT: (&str, &str) = ("provider", "kept");

/// Added to the return page when this call ended nothing: the browser was not
/// signed in on this host, or the form was refused or failed. A login may still
/// be open, here or on the control plane.
const NOTHING_ENDED: (&str, &str) = ("ended", "none");

/// What to sign out of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Enum)]
#[serde(rename_all = "lowercase")]
#[oai(rename_all = "lowercase")]
enum SignOutScope {
    /// Warpgate, then the SSO provider the login came through
    #[default]
    All,
    /// Warpgate only
    Gateway,
}

#[derive(Debug, Deserialize, Object)]
struct SignOutForm {
    /// `all` when absent
    scope: Option<SignOutScope>,
    /// The target whose return page to go to. Read on the control plane only
    target: Option<String>,
}

#[derive(Debug, ApiResponse)]
enum SignOutResponse {
    /// Signed out, or not signed in to begin with. Leads to the SSO provider's
    /// sign-out or to the return page. On a target's own host also the answer
    /// to a form that was refused for its origin or could not end the login
    #[oai(status = 303)]
    SeeOther(
        #[oai(header = "Location")] String,
        #[oai(header = "Cache-Control")] String,
        #[oai(header = "Referrer-Policy")] String,
    ),
    /// The request does not come from a page on this very address, or is
    /// authorized by a ticket or a token, or signing out of Warpgate alone is
    /// off for the login's provider. Nothing has ended
    #[oai(status = 403)]
    Refused,
}

impl SignOutResponse {
    /// Never the address in a body, and none of it in a later request.
    fn see_other(address: String) -> Self {
        Self::SeeOther(address, "no-store".into(), "no-referrer".into())
    }
}

#[OpenApi]
impl Api {
    /// Signs the browser out of Warpgate as a whole, by default at the SSO
    /// provider too. Takes an ordinary form post from a page on the same
    /// origin.
    #[oai(path = "/auth/sign-out", method = "post", operation_id = "sign_out")]
    async fn api_sign_out(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        session_middleware: Data<&Arc<Mutex<SessionStore>>>,
        form: Form<SignOutForm>,
    ) -> poem::Result<SignOutResponse> {
        let services = ctx.services();
        // On a bound host, the target's own return page; `None` elsewhere.
        let bound = match target_bound_to_request_host(&ctx, req).await? {
            Some(target) => {
                let Some(path) = sign_out_return_of(&target).map(ToOwned::to_owned) else {
                    return Err(NotFoundError.into());
                };
                Some((target, path))
            }
            None => None,
        };

        if !is_browser_sign_in(req, session) {
            warn!("Refused a sign-out authorized by a ticket or a token");
            return Ok(SignOutResponse::Refused);
        }
        let Some(own) = stated_own_origin(&ctx, req, bound.is_some()).await else {
            warn!("Refused a sign-out that does not state this address as its origin");
            // On a target's own host the browser gets the target's page, which
            // sees for itself that the user is still signed in.
            return Ok(match (&bound, bound_host_origin(req)) {
                (Some((_, path)), Some(own)) => {
                    SignOutResponse::see_other(marked(return_page(&own, path)?, NOTHING_ENDED))
                }
                _ => SignOutResponse::Refused,
            });
        };

        let signed_in = match &bound {
            Some((target, _)) => is_session_for(session, target),
            None => matches!(session.get_auth(), Some(SessionAuthorization::User { .. })),
        };
        let scope = form.scope.unwrap_or_default();
        let cookie = storage_session_id(req.cookie());
        if !signed_in {
            let path = return_path(services, bound.map(|(_, path)| path), &form).await;
            let page = return_page(&own, &path)?;
            // A second press within seconds: the browser dropped the answer
            // that led to the provider, so it gets one more.
            let provider = match &cookie {
                Some(cookie) if scope == SignOutScope::All => {
                    session_middleware.lock().await.sign_outs.provider(cookie)
                }
                _ => None,
            };
            return Ok(SignOutResponse::see_other(match provider {
                Some(provider) => provider_address(services, &provider, None, page.clone())
                    .await
                    .unwrap_or_else(|| marked(page, PROVIDER_KEPT)),
                None => marked(page, NOTHING_ENDED),
            }));
        }

        // Read before the login ends: its stored sessions go with it.
        let login = match &bound {
            Some(_) => sso_login_shared_by(services, session).await,
            None => session.get_sso_login_state(),
        };
        // The control plane's stored session may have expired before the one
        // here, which knows the provider's name but holds no ID token.
        let provider = match (&login, &bound) {
            (Some(login), _) => Some(login.login_provider()),
            (None, Some(_)) => session.get_bound_login_provider(),
            (None, None) => None,
        };
        let came_through_sso = provider.is_some() || session.get_last_sso_at().is_some();
        if scope == SignOutScope::Gateway
            && let Some(provider) = &provider
            && local_logout_disabled(provider, &*services.config.lock().await)
        {
            return match &bound {
                Some((_, path)) => Ok(SignOutResponse::see_other(marked(
                    return_page(&own, path)?,
                    NOTHING_ENDED,
                ))),
                None => Ok(SignOutResponse::Refused),
            };
        }

        // Before the login ends: a second press may come at any moment.
        let second_press = cookie.zip(provider.as_ref().filter(|_| scope == SignOutScope::All));
        if let Some((cookie, provider)) = &second_press {
            let mut store = session_middleware.lock().await;
            store.sign_outs.hold(cookie, &provider.name);
        }

        // An error leaves the browser its session, so it can try again. It is
        // logged there.
        if let Err(error) =
            end_login_everywhere(session, None, session_middleware.0, services).await
        {
            if let Some((cookie, _)) = &second_press {
                session_middleware.lock().await.sign_outs.forget(cookie);
            }
            return match &bound {
                Some((_, path)) => Ok(SignOutResponse::see_other(marked(
                    return_page(&own, path)?,
                    NOTHING_ENDED,
                ))),
                None => Err(error.into()),
            };
        }
        session.purge();

        let path = return_path(services, bound.map(|(_, path)| path), &form).await;
        let page = return_page(&own, &path)?;
        if let Some((cookie, provider)) = second_press {
            let address = match &login {
                Some(login) => {
                    let token = Some(&login.token);
                    provider_address(services, &provider.name, token, page.clone()).await
                }
                // Without the control plane's stored session there is no ID
                // token, and only an address in the settings works.
                None => configured_sign_out_url(services, &provider.name).await,
            };
            match address {
                Some(address) => return Ok(SignOutResponse::see_other(address)),
                None => session_middleware.lock().await.sign_outs.forget(&cookie),
            }
        }
        Ok(SignOutResponse::see_other(if came_through_sso {
            marked(page, PROVIDER_KEPT)
        } else {
            page.into()
        }))
    }
}

/// Whether the request is a browser's: its session signed in as a user, or
/// not signed in. A ticket or a token never signs anybody out here.
fn is_browser_sign_in(req: &Request, session: &Session) -> bool {
    !is_ticket_session(session)
        && req.data::<AuthenticatedRequestContext>().is_none_or(|ctx| {
            matches!(
                ctx.auth,
                RequestAuthorization::Session(SessionAuthorization::User { .. })
            )
        })
}

/// The SSO login behind a target-host session. That session holds none of it:
/// it is in the control plane's stored browser session, found by the user
/// session the two share. A failed lookup does not stop the sign-out.
async fn sso_login_shared_by(services: &Services, session: &Session) -> Option<SsoLoginState> {
    stored_sso_login(&services.db, session.get_session_id()?)
        .await
        .inspect_err(|error| warn!(%error, "Could not look up the SSO login of a sign-out"))
        .ok()
        .flatten()
}

/// The path to return to: the bound target's own, else that of the target
/// named in the form, else the front page. A target that does not exist, one
/// without the option and a failed lookup are answered alike, so the answer
/// does not say which names exist.
async fn return_path(services: &Services, bound: Option<String>, form: &SignOutForm) -> String {
    if let Some(path) = bound {
        return path;
    }
    let Some(name) = &form.target else {
        return FRONT_PAGE.into();
    };
    match services.config_provider.get_target_by_name(name).await {
        Ok(target) => target
            .as_ref()
            .and_then(sign_out_return_of)
            .unwrap_or(FRONT_PAGE)
            .to_owned(),
        Err(error) => {
            warn!(%error, "Could not look up the target to return to after a sign-out");
            FRONT_PAGE.into()
        }
    }
}

/// `path` on `own`, the address the request has proven to come from.
fn return_page(own: &Origin, path: &str) -> poem::Result<Url> {
    Url::parse(&format!("{}{path}", own.ascii_serialization()))
        .map_err(poem::error::InternalServerError)
}

fn marked(mut page: Url, (name, value): (&str, &str)) -> String {
    page.query_pairs_mut().append_pair(name, value);
    page.into()
}

/// The SSO provider's sign-out address, or `None` when it has none or cannot
/// name it now.
async fn provider_address(
    services: &Services,
    provider: &str,
    token: Option<&WarpgateIdToken>,
    return_page: Url,
) -> Option<String> {
    let found = tokio::time::timeout(
        PROVIDER_TIMEOUT,
        provider_sign_out(services, provider, token, return_page),
    )
    .await;
    match found {
        Ok(Ok(ProviderSignOut::Address(address))) => Some(address),
        Ok(Ok(ProviderSignOut::NoAddress)) => None,
        Ok(Ok(ProviderSignOut::UnknownProvider)) => {
            warn!(%provider, "Signed out of Warpgate only: the SSO provider is no longer configured");
            None
        }
        Ok(Err(error)) => {
            warn!(%provider, %error, "Signed out of Warpgate only: could not find out the SSO provider's sign-out address");
            None
        }
        Err(_) => {
            warn!(%provider, "Signed out of Warpgate only: the SSO provider did not answer in time");
            None
        }
    }
}

#[cfg(test)]
mod tests;
