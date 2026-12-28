use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use cookie::{Cookie, SameSite};
use http::{HeaderValue, header};
use poem::session::SessionStorage;
use poem::web::cookie::CookieJar;
use poem::{Endpoint, IntoResponse, Middleware, Request, Response};
use tracing::warn;

use crate::common::{
    LOOPBACK_SESSION_COOKIE_NAME, SESSION_COOKIE_NAME, decoded_cookie_name, storage_session_id,
};
use crate::session_storage::is_signed_in;

/// The longest a loopback session cookie is kept, whatever `cookie_max_age` says.
pub const LOOPBACK_SESSION_COOKIE_MAX_AGE_CAP: Duration = Duration::from_hours(12);

/// The most loopback session cookies of one request that are looked up,
/// repeats and empty ones counted.
const MAX_LOOPBACK_SESSION_COOKIES: usize = 8;

/// The session cookie on a plain-HTTP loopback listener
/// (`http.plain_http_on_loopback`), installed outside `ServerSession` and
/// inside `CookieGateMiddleware`.
///
/// Inside, Warpgate reads and writes the session under [`SESSION_COOKIE_NAME`]
/// as everywhere else (the API's cookie security schemes name it too). The
/// browser only ever holds [`LOOPBACK_SESSION_COOKIE_NAME`]: on the way in it
/// is renamed to the session cookie, and a session cookie the browser sent
/// under its own name is dropped; on the way out the session cookie is renamed
/// and given exactly `HttpOnly`, `SameSite=Strict`, no `Domain` (host-only),
/// no `Secure` (Safari drops a `Secure` cookie on `http://localhost`) and a
/// `Max-Age` of at most [`LOOPBACK_SESSION_COOKIE_MAX_AGE_CAP`].
///
/// When a request carries several cookies of this name, they are looked up in
/// `storage`, the session middleware's own, and the one signed-in session is
/// used, whatever their order and whatever else is stored. When none is signed
/// in, the one stored session is used (a sign-in under way keeps its session).
/// When two different ones are signed in, none is signed in and not exactly
/// one is stored, or there are more than [`MAX_LOOPBACK_SESSION_COOKIES`]
/// cookies, the request has no session. A single cookie is passed on without a
/// lookup.
pub struct LoopbackSessionCookieMiddleware<S> {
    max_age: Duration,
    storage: Arc<S>,
}

impl<S> LoopbackSessionCookieMiddleware<S> {
    /// `max_age` is the session's own lifetime (`cookie_max_age`), capped
    /// here; `storage` is where the session middleware loads sessions from.
    pub fn new(max_age: Duration, storage: S) -> Self {
        Self {
            max_age: max_age.min(LOOPBACK_SESSION_COOKIE_MAX_AGE_CAP),
            storage: Arc::new(storage),
        }
    }
}

impl<S: SessionStorage, E: Endpoint> Middleware<E> for LoopbackSessionCookieMiddleware<S> {
    type Output = LoopbackSessionCookieEndpoint<S, E>;

    fn transform(&self, inner: E) -> Self::Output {
        LoopbackSessionCookieEndpoint {
            inner,
            max_age: self.max_age,
            storage: self.storage.clone(),
        }
    }
}

pub struct LoopbackSessionCookieEndpoint<S, E> {
    inner: E,
    max_age: Duration,
    storage: Arc<S>,
}

impl<S: SessionStorage, E: Endpoint> Endpoint for LoopbackSessionCookieEndpoint<S, E> {
    type Output = Response;

    async fn call(&self, mut req: Request) -> poem::Result<Self::Output> {
        // Only text values are translated: poem's cookie jar skips the
        // others, so no session can be read from one. They are passed on as
        // they came, after the translated ones (the cookie gate sends one
        // beside the session's when the browser's cookies are not all text).
        let (text, other): (Vec<HeaderValue>, Vec<HeaderValue>) = req
            .headers()
            .get_all(header::COOKIE)
            .iter()
            .cloned()
            .partition(|value| value.to_str().is_ok());
        let translated = request_cookie_header(text.iter().filter_map(|value| value.to_str().ok()));
        if let Some(cookies) = translated {
            let cookies = with_one_session(cookies, self.storage.as_ref()).await?;
            let headers = req.headers_mut();
            headers.remove(header::COOKIE);
            if !cookies.is_empty()
                && let Ok(value) = HeaderValue::from_str(&cookies)
            {
                headers.append(header::COOKIE, value);
            }
            for value in other {
                headers.append(header::COOKIE, value);
            }
        }

        let mut resp = self.inner.call(req).await?.into_response();

        if let header::Entry::Occupied(mut entry) = resp.headers_mut().entry(header::SET_COOKIE) {
            for value in entry.iter_mut() {
                if let Ok(set_cookie) = value.to_str()
                    && let Some(loopback) = loopback_set_cookie(set_cookie, self.max_age)
                    && let Ok(loopback) = HeaderValue::from_str(&loopback)
                {
                    *value = loopback;
                }
            }
        }

        Ok(resp)
    }
}

/// `cookies`, a translated `Cookie` header, with at most one session pair: a
/// single one as it is, of several the one [`session_to_use`] finds.
async fn with_one_session<S: SessionStorage>(cookies: String, storage: &S) -> poem::Result<String> {
    let (sessions, others): (Vec<&str>, Vec<&str>) = cookies.split("; ").partition(|pair| {
        pair.split_once('=')
            .is_some_and(|(name, _)| name == SESSION_COOKIE_NAME)
    });
    if sessions.len() <= 1 {
        return Ok(cookies);
    }
    let session = session_to_use(&sessions, storage).await?;
    if session.is_none() {
        warn!(
            count = sessions.len(),
            "Ignored several loopback session cookies: not exactly one signed-in session among them, nor exactly one stored session with none signed in"
        );
    }
    Ok(session
        .into_iter()
        .chain(others)
        .collect::<Vec<_>>()
        .join("; "))
}

/// The pair of `sessions` that names the session to use: the one signed-in
/// session among them ([`is_signed_in`]), or, when none is signed in, the one
/// stored session. Each is loaded as the session middleware would load it, its
/// id read from the pair as it reads it. `None` when two different ones are
/// signed in, when none is and not exactly one is stored, or, without a
/// lookup, when there are more than [`MAX_LOOPBACK_SESSION_COOKIES`]. A failed
/// lookup fails the request, as it does for a single cookie.
async fn session_to_use<'a, S: SessionStorage>(
    sessions: &[&'a str],
    storage: &S,
) -> poem::Result<Option<&'a str>> {
    if sessions.len() > MAX_LOOPBACK_SESSION_COOKIES {
        return Ok(None);
    }
    let mut seen = HashSet::new();
    let mut signed_in = None;
    let mut unfinished = Vec::new();
    for pair in sessions {
        let id = pair
            .parse::<CookieJar>()
            .ok()
            .and_then(|jar| storage_session_id(&jar))
            // Never a session's; PostgreSQL fails a query for an id with a
            // NUL, which would fail the request.
            .filter(|id| !id.is_empty() && !id.contains('\0'));
        let Some(id) = id else {
            continue;
        };
        if seen.contains(&id) {
            continue;
        }
        if let Some(entries) = storage.load_session(&id).await? {
            if !is_signed_in(&entries) {
                // A signed-in one may still follow.
                unfinished.push(*pair);
            } else if signed_in.replace(*pair).is_some() {
                return Ok(None);
            }
        }
        seen.insert(id);
    }
    Ok(signed_in.or(match unfinished.as_slice() {
        [pair] => Some(*pair),
        _ => None,
    }))
}

/// The request's `Cookie` header as Warpgate reads it on a loopback listener:
/// the loopback cookie under the session cookie's name, and any cookie sent
/// under the session cookie's own name dropped. Names are compared decoded,
/// as poem decodes them. Every other pair is kept as sent, and so is every
/// loopback cookie when there are several (see [`with_one_session`]). `None`
/// when there is nothing to change.
fn request_cookie_header<S: AsRef<str>>(values: impl IntoIterator<Item = S>) -> Option<String> {
    let mut changed = false;
    let mut pairs = Vec::new();
    for value in values {
        for pair in value.as_ref().split(';') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            let (name, cookie_value) = pair.split_once('=').unwrap_or((pair, ""));
            let name = decoded_cookie_name(name);
            if name == SESSION_COOKIE_NAME {
                changed = true;
            } else if name == LOOPBACK_SESSION_COOKIE_NAME {
                changed = true;
                pairs.push(format!("{SESSION_COOKIE_NAME}={}", cookie_value.trim()));
            } else {
                pairs.push(pair.to_owned());
            }
        }
    }
    changed.then(|| pairs.join("; "))
}

/// The loopback form of a session `Set-Cookie`, or `None` for any other
/// cookie. A removal (`Max-Age=0`) stays a removal.
fn loopback_set_cookie(set_cookie: &str, max_age: Duration) -> Option<String> {
    let mut cookie = Cookie::parse(set_cookie).ok()?;
    if cookie.name() != SESSION_COOKIE_NAME {
        return None;
    }
    cookie.set_name(LOOPBACK_SESSION_COOKIE_NAME);
    cookie.unset_domain();
    cookie.set_path("/");
    cookie.set_secure(false);
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Strict);
    if cookie.max_age() != Some(cookie::time::Duration::ZERO) {
        let seconds = max_age
            .min(LOOPBACK_SESSION_COOKIE_MAX_AGE_CAP)
            .as_secs()
            .try_into()
            .unwrap_or(i64::MAX);
        cookie.set_max_age(cookie::time::Duration::seconds(seconds));
    }
    Some(cookie.to_string())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use cookie::{Cookie, SameSite};
    use poem::session::{MemoryStorage, ServerSession, Session};
    use poem::test::{TestClient, TestResponse};
    use poem::{Endpoint, EndpointExt, Request, Route, get, handler};
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::auth::SessionAuthorization;

    use super::{LOOPBACK_SESSION_COOKIE_MAX_AGE_CAP, LoopbackSessionCookieMiddleware};
    use crate::common::{
        LOOPBACK_SESSION_COOKIE_NAME, SESSION_COOKIE_NAME, SessionExt, session_cookie_config,
    };

    #[handler]
    async fn login(session: &Session) -> &'static str {
        session.set_auth(SessionAuthorization::User {
            user_id: UserId(Uuid::from_u128(1)),
            username: "alice".into(),
        });
        "ok"
    }

    #[handler]
    async fn logout(session: &Session) -> &'static str {
        session.purge();
        "ok"
    }

    #[handler]
    async fn echo_cookie(req: &Request) -> String {
        req.header(http::header::COOKIE)
            .unwrap_or_default()
            .to_owned()
    }

    /// The session wiring of `lib.rs`, without `CookieGateMiddleware` (it
    /// needs a `Services`), which sits outside the loopback middleware there.
    fn app(loopback: bool, max_age: Duration) -> impl Endpoint {
        Route::new()
            .at("/login", get(login))
            .at("/logout", get(logout))
            .at("/echo", get(echo_cookie))
            .with(ServerSession::new(
                session_cookie_config().max_age(max_age),
                MemoryStorage::new(),
            ))
            .with_if(
                loopback,
                LoopbackSessionCookieMiddleware::new(max_age, MemoryStorage::new()),
            )
    }

    fn set_cookies(resp: &TestResponse) -> Vec<Cookie<'static>> {
        resp.0
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(|value| Cookie::parse(value.to_owned()).unwrap())
            .collect()
    }

    fn only_set_cookie(resp: &TestResponse) -> Cookie<'static> {
        let mut cookies = set_cookies(resp);
        assert_eq!(cookies.len(), 1, "{cookies:?}");
        cookies.remove(0)
    }

    #[tokio::test]
    async fn unit_loopback_session_cookie_attributes() {
        let cli = TestClient::new(app(true, Duration::from_hours(24)));
        let resp = cli.get("/login").send().await;
        resp.assert_status_is_ok();

        let cookie = only_set_cookie(&resp);
        assert_eq!(cookie.name(), LOOPBACK_SESSION_COOKIE_NAME);
        assert!(!cookie.value().is_empty());
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.same_site(), Some(SameSite::Strict));
        assert_ne!(cookie.secure(), Some(true));
        assert_eq!(cookie.domain(), None);
        assert_eq!(cookie.path(), Some("/"));
        // The session's 24h, capped at 12h.
        assert_eq!(cookie.max_age(), Some(cookie::time::Duration::hours(12)));
        assert_eq!(
            LOOPBACK_SESSION_COOKIE_MAX_AGE_CAP,
            Duration::from_hours(12)
        );
    }

    #[tokio::test]
    async fn unit_loopback_session_cookie_keeps_a_shorter_session_lifetime() {
        let cli = TestClient::new(app(true, Duration::from_hours(1)));
        let resp = cli.get("/login").send().await;

        let cookie = only_set_cookie(&resp);
        assert_eq!(cookie.name(), LOOPBACK_SESSION_COOKIE_NAME);
        assert_eq!(cookie.max_age(), Some(cookie::time::Duration::hours(1)));
    }

    #[tokio::test]
    async fn unit_session_cookie_unchanged_outside_loopback_mode() {
        let cli = TestClient::new(app(false, Duration::from_hours(24)));
        let resp = cli.get("/login").send().await;

        let cookie = only_set_cookie(&resp);
        assert_eq!(cookie.name(), SESSION_COOKIE_NAME);
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.same_site(), Some(SameSite::Lax));
        assert_eq!(cookie.max_age(), Some(cookie::time::Duration::hours(24)));
    }

    #[tokio::test]
    async fn unit_loopback_session_cookie_is_read_back_and_removed() {
        let cli = TestClient::new(app(true, Duration::from_hours(24)));
        let login_cookie = only_set_cookie(&cli.get("/login").send().await);

        let resp = cli
            .get("/logout")
            .header(
                "cookie",
                format!("{LOOPBACK_SESSION_COOKIE_NAME}={}", login_cookie.value()),
            )
            .send()
            .await;
        resp.assert_status_is_ok();

        let removal = only_set_cookie(&resp);
        assert_eq!(removal.name(), LOOPBACK_SESSION_COOKIE_NAME);
        assert_eq!(removal.max_age(), Some(cookie::time::Duration::ZERO));
    }

    #[tokio::test]
    async fn unit_loopback_request_cookie_is_renamed_and_a_raw_session_cookie_dropped() {
        let cli = TestClient::new(app(true, Duration::from_hours(24)));
        let resp = cli
            .get("/echo")
            .header(
                "cookie",
                format!("{LOOPBACK_SESSION_COOKIE_NAME}=abc; {SESSION_COOKIE_NAME}=forged; app=1"),
            )
            .send()
            .await;

        resp.assert_text(format!("{SESSION_COOKIE_NAME}=abc; app=1"))
            .await;
    }

    #[handler]
    async fn echo_cookie_bytes(req: &Request) -> String {
        req.headers()
            .get_all(http::header::COOKIE)
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    /// A `Cookie` header that is not text (the cookie gate sends the
    /// browser's other cookies in one when they are not) is passed on beside
    /// the translated one, not lost.
    #[tokio::test]
    async fn unit_loopback_request_keeps_a_cookie_header_that_is_not_text() {
        let cli = TestClient::new(Route::new().at("/echo", get(echo_cookie_bytes)).with(
            LoopbackSessionCookieMiddleware::new(Duration::from_hours(1), MemoryStorage::new()),
        ));
        let utf8 = http::HeaderValue::from_bytes("app=caf\u{e9}".as_bytes()).unwrap();
        let resp = cli
            .get("/echo")
            .header("cookie", format!("{LOOPBACK_SESSION_COOKIE_NAME}=abc"))
            .header("cookie", utf8)
            .send()
            .await;

        resp.assert_text(format!("{SESSION_COOKIE_NAME}=abc | app=caf\u{e9}"))
            .await;
    }

    #[tokio::test]
    async fn unit_request_cookies_unchanged_outside_loopback_mode() {
        let sent = format!("{LOOPBACK_SESSION_COOKIE_NAME}=abc; {SESSION_COOKIE_NAME}=xyz; app=1");
        let cli = TestClient::new(app(false, Duration::from_hours(24)));
        let resp = cli.get("/echo").header("cookie", sent.clone()).send().await;

        resp.assert_text(sent).await;
    }

    #[test]
    fn unit_loopback_request_cookie_header_leaves_other_cookies_alone() {
        assert_eq!(super::request_cookie_header(["app=1; other=2"]), None);
        assert_eq!(
            super::request_cookie_header([format!("{SESSION_COOKIE_NAME}=forged")]),
            Some(String::new())
        );
    }

    #[test]
    fn unit_loopback_request_cookie_header_compares_decoded_names() {
        assert_eq!(
            super::request_cookie_header([
                "warpgate%2Dhttp%2Dsession=forged; warpgate%2dloopback%2dsession=abc; app=1"
            ]),
            Some(format!("{SESSION_COOKIE_NAME}=abc; app=1"))
        );
        assert_eq!(
            super::request_cookie_header([" warpgate-http-%73ession =forged"]),
            Some(String::new())
        );
    }

    #[tokio::test]
    async fn unit_loopback_request_drops_an_encoded_session_cookie_name() {
        let cli = TestClient::new(app(true, Duration::from_hours(24)));
        let resp = cli
            .get("/echo")
            .header("cookie", "warpgate%2Dhttp%2Dsession=forged; app=1")
            .send()
            .await;

        resp.assert_text("app=1").await;
    }

    #[test]
    fn unit_loopback_set_cookie_leaves_other_cookies_alone() {
        assert_eq!(
            super::loopback_set_cookie("app=1; Path=/; Secure", Duration::from_hours(1)),
            None
        );
    }

    /// Several loopback session cookies in one request.
    mod several {
        use std::collections::BTreeMap;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use http::StatusCode;
        use poem::endpoint::BoxEndpoint;
        use poem::session::{ServerSession, Session, SessionStorage};
        use poem::test::TestClient;
        use poem::{EndpointExt, IntoResponse, Response, Route, get, handler};
        use sea_orm::{DatabaseConnection, EntityTrait};
        use serde_json::Value;
        use uuid::Uuid;
        use warpgate_common::{TargetId, UserId};
        use warpgate_common_http::auth::{SessionAuthorization, UnauthenticatedRequestContext};
        use warpgate_db_entities::HttpSession;

        use super::super::LoopbackSessionCookieMiddleware;
        use super::{login, only_set_cookie};
        use crate::common::{
            BoundSessionAuthorization, HOST_SESSION_COOKIE_NAME, LOOPBACK_SESSION_COOKIE_NAME,
            SessionExt, session_cookie_config,
        };
        use crate::middleware::CookieGateMiddleware;
        use crate::session::SESSION_ID_SESSION_KEY;
        use crate::session_storage::SharedSessionStorage;
        use crate::test_db::{insert_open_user_session, memory_db, services};

        const MAX_AGE: Duration = Duration::from_hours(1);

        /// Whose session it is: the user it is signed in as, or the name an
        /// unfinished one carries under [`UNFINISHED_KEY`]; 401 without one.
        #[handler]
        async fn whoami(session: &Session) -> Response {
            session
                .get_auth()
                .map(|auth| auth.username().clone())
                .or_else(|| session.get_bound_auth().map(|bound| bound.username))
                .or_else(|| session.get::<String>(UNFINISHED_KEY))
                .map_or_else(
                    || StatusCode::UNAUTHORIZED.into_response(),
                    IntoResponse::into_response,
                )
        }

        const UNFINISHED_KEY: &str = "unfinished";

        const ALICE: UserId = UserId(Uuid::from_u128(1));
        const BOB: UserId = UserId(Uuid::from_u128(2));
        const CAROL: UserId = UserId(Uuid::from_u128(3));

        /// What is stored under `id`: `alice` is signed in as a user
        /// (`expired` too), `bob` by a ticket, `carol` on a target's host;
        /// `half` and `half2` have a user session but nobody signed in.
        async fn stored_entries(db: &DatabaseConnection, id: &str) -> BTreeMap<String, Value> {
            let user_id = match id {
                "bob" => BOB,
                "carol" => CAROL,
                _ => ALICE,
            };
            let username = id.to_owned();
            let session = Session::default();
            session.set(
                SESSION_ID_SESSION_KEY,
                insert_open_user_session(db, user_id).await,
            );
            match id {
                "half" | "half2" => session.set(UNFINISHED_KEY, id),
                "bob" => session.set_auth(SessionAuthorization::Ticket {
                    user_id,
                    username,
                    target_id: TargetId(Uuid::from_u128(4)),
                    ticket_id: Some(Uuid::from_u128(5)),
                }),
                "carol" => session.set_bound_auth(BoundSessionAuthorization {
                    user_id,
                    username,
                    target_id: TargetId(Uuid::from_u128(4)),
                    hostname: "app.example.com".into(),
                }),
                _ => session.set_auth(SessionAuthorization::User { user_id, username }),
            }
            session.entries()
        }

        /// The shared storage, noting each id looked up through it.
        struct Noting {
            inner: SharedSessionStorage,
            lookups: Arc<Mutex<Vec<String>>>,
        }

        impl SessionStorage for Noting {
            async fn load_session<'a>(
                &'a self,
                session_id: &'a str,
            ) -> poem::Result<Option<BTreeMap<String, Value>>> {
                self.lookups.lock().unwrap().push(session_id.to_owned());
                self.inner.load_session(session_id).await
            }

            async fn update_session<'a>(
                &'a self,
                _: &'a str,
                _: &'a BTreeMap<String, Value>,
                _: Option<Duration>,
            ) -> poem::Result<()> {
                panic!("a lookup never writes a session")
            }

            async fn remove_session<'a>(&'a self, _: &'a str) -> poem::Result<()> {
                panic!("a lookup never removes a session")
            }
        }

        struct Stack {
            cli: TestClient<BoxEndpoint<'static>>,
            db: DatabaseConnection,
            storage: SharedSessionStorage,
            /// The ids the loopback middleware looked up.
            lookups: Arc<Mutex<Vec<String>>>,
        }

        impl Stack {
            /// The session wiring of `lib.rs`, the cookie gate included, over
            /// a database with the sessions [`stored_entries`] describes.
            async fn new(plain_http: bool) -> Self {
                let db = memory_db().await;
                let storage = SharedSessionStorage::new(db.clone());
                for (id, expires) in [
                    ("alice", MAX_AGE),
                    ("bob", MAX_AGE),
                    ("carol", MAX_AGE),
                    ("half", MAX_AGE),
                    ("half2", MAX_AGE),
                    ("expired", Duration::ZERO),
                ] {
                    let entries = stored_entries(&db, id).await;
                    storage
                        .update_session(id, &entries, Some(expires))
                        .await
                        .unwrap();
                }
                let lookups = Arc::new(Mutex::new(Vec::new()));
                let noting = Noting {
                    inner: storage.clone(),
                    lookups: lookups.clone(),
                };
                let ctx = UnauthenticatedRequestContext::new(services(db.clone()).await).await;
                let app = Route::new()
                    .at("/login", get(login))
                    .at("/whoami", get(whoami))
                    .with(ServerSession::new(
                        session_cookie_config().max_age(MAX_AGE),
                        storage.clone(),
                    ))
                    .with_if(
                        plain_http,
                        LoopbackSessionCookieMiddleware::new(MAX_AGE, noting),
                    )
                    .with(CookieGateMiddleware::new(plain_http, None))
                    .data(ctx)
                    .map_to_response()
                    .boxed();
                Self {
                    cli: TestClient::new(app),
                    db,
                    storage,
                    lookups,
                }
            }

            /// Who a request with these `Cookie` headers is; `None` for a 401.
            async fn user(&self, headers: &[String]) -> Option<String> {
                self.lookups.lock().unwrap().clear();
                let mut req = self.cli.get("/whoami").header("host", "localhost");
                for header in headers {
                    req = req.header("cookie", header);
                }
                let resp = req.send().await;
                if resp.0.status() == StatusCode::UNAUTHORIZED {
                    return None;
                }
                resp.assert_status_is_ok();
                Some(resp.0.into_body().into_string().await.unwrap())
            }

            /// [`Self::user`] for one header with a loopback session cookie
            /// per value.
            async fn user_of(&self, values: &[&str]) -> Option<String> {
                self.user(&[pairs(values).join("; ")]).await
            }

            fn looked_up(&self) -> Vec<String> {
                self.lookups.lock().unwrap().clone()
            }

            async fn rows(&self) -> Vec<HttpSession::Model> {
                HttpSession::Entity::find().all(&self.db).await.unwrap()
            }
        }

        fn pairs(values: &[&str]) -> Vec<String> {
            values
                .iter()
                .map(|value| format!("{LOOPBACK_SESSION_COOKIE_NAME}={value}"))
                .collect()
        }

        #[tokio::test]
        async fn unit_loopback_the_one_valid_session_is_used_in_any_order() {
            let stack = Stack::new(true).await;
            for values in [
                ["alice", "x", "y"],
                ["x", "alice", "y"],
                ["x", "y", "alice"],
                ["", "alice", ""],
                ["expired", "alice", "x"],
                // Not UTF-8 once decoded, and a NUL: no session's.
                ["%FF", "%00", "alice"],
            ] {
                assert_eq!(
                    stack.user_of(&values).await.as_deref(),
                    Some("alice"),
                    "{values:?}"
                );
            }
            assert_eq!(stack.looked_up(), ["alice"]);
        }

        #[tokio::test]
        async fn unit_loopback_no_valid_session_among_several_is_refused() {
            let stack = Stack::new(true).await;
            for values in [&["x", "y"][..], &["x", "x"], &["", ""], &["expired", "x"]] {
                assert_eq!(stack.user_of(values).await, None, "{values:?}");
            }
        }

        /// The same session twice is one session, also when one of the pairs
        /// spells it percent-encoded, as poem decodes it.
        #[tokio::test]
        async fn unit_loopback_the_same_valid_session_twice_is_used() {
            let stack = Stack::new(true).await;
            assert_eq!(
                stack.user_of(&["alice", "alice"]).await.as_deref(),
                Some("alice")
            );
            assert_eq!(stack.looked_up(), ["alice"]);
            for values in [
                ["alice", "alice", "x"],
                ["alice", "x", "alice"],
                ["alice", "x", "%61lice"],
            ] {
                assert_eq!(
                    stack.user_of(&values).await.as_deref(),
                    Some("alice"),
                    "{values:?}"
                );
                assert_eq!(stack.looked_up().len(), 2, "{values:?}");
            }
        }

        #[tokio::test]
        async fn unit_loopback_two_different_valid_sessions_are_refused() {
            let stack = Stack::new(true).await;
            for values in [
                &["alice", "bob"][..],
                &["bob", "alice"],
                &["alice", "x", "bob"],
                &["alice", "alice", "bob"],
            ] {
                assert_eq!(stack.user_of(values).await, None, "{values:?}");
            }
        }

        /// The user of a request with these values, the same in both orders.
        async fn user_in_both_orders(stack: &Stack, values: &[&str]) -> Option<String> {
            let user = stack.user_of(values).await;
            let reversed: Vec<&str> = values.iter().rev().copied().collect();
            assert_eq!(stack.user_of(&reversed).await, user, "{values:?}");
            user
        }

        /// Signed in as a user, by a ticket or on a target's host: each is
        /// used beside sessions nobody is signed in to, however many.
        #[tokio::test]
        async fn unit_loopback_the_signed_in_session_is_used_beside_unfinished_ones() {
            let stack = Stack::new(true).await;
            for signed_in in ["alice", "bob", "carol"] {
                for values in [
                    &[signed_in, "half"][..],
                    &[signed_in, "half", "x"],
                    &["half", signed_in, "x"],
                    &[signed_in, "half", "half2"],
                    &["half", signed_in, "half2"],
                ] {
                    assert_eq!(
                        user_in_both_orders(&stack, values).await.as_deref(),
                        Some(signed_in),
                        "{values:?}"
                    );
                }
            }
        }

        #[tokio::test]
        async fn unit_loopback_two_different_signed_in_sessions_are_refused() {
            let stack = Stack::new(true).await;
            for values in [
                &["alice", "bob"][..],
                &["alice", "carol"],
                &["bob", "carol"],
                &["alice", "half", "bob"],
                &["half", "alice", "bob"],
            ] {
                assert_eq!(
                    user_in_both_orders(&stack, values).await,
                    None,
                    "{values:?}"
                );
            }
        }

        /// With nobody signed in, the one stored session is used, so a
        /// sign-in under way goes on in it.
        #[tokio::test]
        async fn unit_loopback_one_unfinished_session_is_used_when_none_is_signed_in() {
            let stack = Stack::new(true).await;
            for values in [
                &["half", "x"][..],
                &["half", "half"],
                &["half", "expired", "x"],
            ] {
                assert_eq!(
                    user_in_both_orders(&stack, values).await.as_deref(),
                    Some("half"),
                    "{values:?}"
                );
            }
        }

        #[tokio::test]
        async fn unit_loopback_two_unfinished_sessions_are_refused() {
            let stack = Stack::new(true).await;
            for values in [&["half", "half2"][..], &["half", "x", "half2"]] {
                assert_eq!(
                    user_in_both_orders(&stack, values).await,
                    None,
                    "{values:?}"
                );
            }
        }

        #[tokio::test]
        async fn unit_loopback_eight_session_cookies_are_looked_up_and_nine_are_not() {
            let stack = Stack::new(true).await;
            let eight = ["1", "2", "3", "4", "5", "6", "7", "alice"];
            assert_eq!(stack.user_of(&eight).await.as_deref(), Some("alice"));
            assert_eq!(stack.looked_up(), eight);

            for nine in [
                ["1", "2", "3", "4", "5", "6", "7", "8", "alice"],
                ["alice", "1", "2", "3", "4", "5", "6", "7", "8"],
                // Repeats and empty values count.
                ["alice"; 9],
                ["", "", "", "", "", "", "", "", "alice"],
            ] {
                assert_eq!(stack.user_of(&nine).await, None, "{nine:?}");
                assert!(stack.looked_up().is_empty(), "{nine:?}");
            }
        }

        #[tokio::test]
        async fn unit_loopback_session_cookies_in_several_headers_count_together() {
            let stack = Stack::new(true).await;
            assert_eq!(
                stack.user(&pairs(&["x", "alice"])).await.as_deref(),
                Some("alice")
            );
            assert_eq!(stack.user(&pairs(&["alice", "bob"])).await, None);
            let nine = ["1", "2", "3", "4", "5", "6", "7", "8", "alice"];
            assert_eq!(stack.user(&pairs(&nine)).await, None);
            assert!(stack.looked_up().is_empty());
        }

        /// The gate drops a name that is not byte-exact before the choice, so
        /// it neither counts nor is read.
        #[tokio::test]
        async fn unit_loopback_an_encoded_session_cookie_name_is_not_a_choice() {
            let stack = Stack::new(true).await;
            let encoded = "warpgate%2Dloopback%2Dsession=bob";
            assert_eq!(
                stack
                    .user(&[format!("{encoded}; {}", pairs(&["x", "alice"]).join("; "))])
                    .await
                    .as_deref(),
                Some("alice")
            );
            assert_eq!(stack.looked_up(), ["x", "alice"]);
            assert_eq!(stack.user(&[encoded.to_owned()]).await, None);
        }

        #[tokio::test]
        async fn unit_loopback_a_single_session_cookie_is_not_looked_up_here() {
            let stack = Stack::new(true).await;
            assert_eq!(stack.user_of(&["alice"]).await.as_deref(), Some("alice"));
            assert_eq!(stack.user_of(&["x"]).await, None);
            assert_eq!(stack.user_of(&["expired"]).await, None);
            assert!(stack.looked_up().is_empty());
        }

        #[tokio::test]
        async fn unit_loopback_choosing_a_session_changes_no_stored_session() {
            let stack = Stack::new(true).await;
            let before = stack.rows().await;
            assert_eq!(before.len(), 6);
            assert!(stack.user_of(&["x", "alice"]).await.is_some());
            assert!(stack.user_of(&["bob", "alice"]).await.is_none());
            assert!(stack.user_of(&["x", "expired"]).await.is_none());
            assert!(stack.user_of(&["half", "alice"]).await.is_some());
            assert!(stack.user_of(&["half", "half2"]).await.is_none());
            assert_eq!(stack.rows().await, before);
        }

        /// A sign-in beside cookies that give the request no session starts a
        /// session of its own, and the next request, with all of them in any
        /// order, has it.
        #[tokio::test]
        async fn unit_loopback_a_sign_in_beside_other_session_cookies_holds() {
            let stack = Stack::new(true).await;
            for others in [&["x"][..], &["x", "y"], &["half", "half2"]] {
                let resp = stack
                    .cli
                    .get("/login")
                    .header("host", "localhost")
                    .header("cookie", pairs(others).join("; "))
                    .send()
                    .await;
                resp.assert_status_is_ok();
                let new = only_set_cookie(&resp);
                assert_eq!(new.name(), LOOPBACK_SESSION_COOKIE_NAME);
                assert!(!others.contains(&new.value()));
                assert!(
                    stack
                        .storage
                        .load_session(new.value())
                        .await
                        .unwrap()
                        .is_some()
                );

                let mut after: Vec<&str> = others.iter().copied().chain([new.value()]).collect();
                assert_eq!(stack.user_of(&after).await.as_deref(), Some("alice"));
                after.reverse();
                assert_eq!(stack.user_of(&after).await.as_deref(), Some("alice"));
            }
        }

        /// On a TLS listener two session cookies leave none, valid or not.
        #[tokio::test]
        async fn unit_host_session_cookie_sent_twice_is_refused() {
            let stack = Stack::new(false).await;
            let cookie = |value: &str| format!("{HOST_SESSION_COOKIE_NAME}={value}");
            assert_eq!(
                stack.user(&[cookie("alice")]).await.as_deref(),
                Some("alice")
            );
            for (a, b) in [("alice", "x"), ("x", "alice"), ("alice", "alice")] {
                let sent = format!("{}; {}", cookie(a), cookie(b));
                assert_eq!(stack.user(&[sent]).await, None, "{a} {b}");
            }
            assert!(stack.looked_up().is_empty());
        }
    }
}
