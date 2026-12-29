//! A second press of a sign-out button, as in a double click.
//!
//! The browser drops the answer to the first press, the one that leads to the
//! SSO provider, and follows the answer to the second. By then the login has
//! ended, so without help the user would never reach the provider and stay
//! signed in there. For a few seconds this node therefore knows which provider
//! the login of a session cookie came through, and the browser keeps that
//! cookie as long. It opens nothing any more: the login has ended and its
//! stored browser session is gone.
//!
//! Only a hash of the cookie's value and the provider's name are held, in
//! memory: no ID token and no address. Another node does not know them, so a
//! second press served there is answered as one from a browser that is not
//! signed in.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use poem::middleware::CookieJarManager;
use poem::web::Data;
use poem::{Endpoint, EndpointExt, FromRequest, Request, Response};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::common::{session_cookie_config, storage_session_id};
use crate::session::SessionStore;

/// How long after a sign-out another press still leads to the provider.
const WINDOW: Duration = Duration::from_secs(30);

/// The most sign-outs held at a time. Past it a new one is not held, and only
/// a second press goes without help.
const MAX_HELD: usize = 10_000;

type CookieHash = [u8; 32];

struct SignedOut {
    provider: String,
    at: Instant,
}

/// The sign-outs of the last seconds, by the session cookie they came with.
#[derive(Default)]
pub struct RecentSignOuts(HashMap<CookieHash, SignedOut>);

impl RecentSignOuts {
    /// Holds the provider that the login behind the cookie value `cookie` came
    /// through. Held before the login ends, so that a press that finds it
    /// ended finds this.
    pub fn hold(&mut self, cookie: &str, provider: &str) {
        self.hold_at(cookie, provider, Instant::now());
    }

    /// For a sign-out that failed or does not lead to the provider.
    pub fn forget(&mut self, cookie: &str) {
        self.0.remove(&hash(cookie));
    }

    /// The provider to lead another press with this cookie value to.
    pub fn provider(&self, cookie: &str) -> Option<String> {
        self.provider_at(cookie, Instant::now())
    }

    fn hold_at(&mut self, cookie: &str, provider: &str, now: Instant) {
        self.0
            .retain(|_, held| now.saturating_duration_since(held.at) < WINDOW);
        if self.0.len() < MAX_HELD {
            self.0.insert(
                hash(cookie),
                SignedOut {
                    provider: provider.to_owned(),
                    at: now,
                },
            );
        }
    }

    fn provider_at(&self, cookie: &str, now: Instant) -> Option<String> {
        self.0
            .get(&hash(cookie))
            .filter(|held| now.saturating_duration_since(held.at) < WINDOW)
            .map(|held| held.provider.clone())
    }
}

fn hash(cookie: &str) -> CookieHash {
    Sha256::digest(cookie.as_bytes()).into()
}

/// Goes right around the session middleware, which takes the cookie away from
/// a signed-out browser: one whose sign-out is held keeps it for as long.
pub fn keep_cookie_for_second_press<E: Endpoint + 'static>(
    ep: E,
) -> impl Endpoint<Output = Response> {
    ep.around(|ep, req: Request| async move {
        let store = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(&req)
            .await?
            .clone();
        let jar = req.cookie().clone();
        let cookie = storage_session_id(&jar);
        let resp = ep.call(req).await?;
        if let Some(cookie) = cookie
            && storage_session_id(&jar).is_none()
            && store.lock().await.sign_outs.provider(&cookie).is_some()
        {
            session_cookie_config()
                .max_age(WINDOW)
                .set_cookie_value(&jar, &cookie);
        }
        Ok(resp)
    })
    // Outside, so that both layers write to the same cookie jar.
    .with(CookieJarManager::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_out_is_held_for_its_cookie_and_its_time_only() {
        let start = Instant::now();
        let mut held = RecentSignOuts::default();
        held.hold_at("one", "idp", start);
        let last = start + WINDOW - Duration::from_millis(1);
        assert_eq!(held.provider_at("one", last).as_deref(), Some("idp"));
        assert_eq!(held.provider_at("one", start + WINDOW), None);
        assert_eq!(held.provider_at("two", start), None);

        held.hold_at("two", "idp", start + WINDOW);
        assert_eq!(held.0.len(), 1, "an old one is dropped with the next");
        held.forget("two");
        assert_eq!(held.provider_at("two", start + WINDOW), None);
    }

    #[test]
    fn no_more_than_the_most_are_held() {
        let now = Instant::now();
        let mut held = RecentSignOuts::default();
        for n in 0..=MAX_HELD {
            held.hold_at(&n.to_string(), "idp", now);
        }
        assert_eq!(held.0.len(), MAX_HELD);
    }
}
