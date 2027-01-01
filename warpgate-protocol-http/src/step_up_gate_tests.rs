//! The periodic SSO re-check covers every session route on the `/@warpgate`
//! surface (the gateway API and the admin API) except login, SSO start and
//! return, logout and info. The gate lives in `inject_request_authorization`,
//! so a route cannot sit outside it; these tests walk the route tables to keep
//! it that way and drive the real gate over HTTP.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use poem::http::{Method, StatusCode};
use poem::session::{ServerSession, Session};
use poem::test::{TestClient, TestResponse};
use poem::web::{Data, Query};
use poem::{Endpoint, EndpointExt, FromRequest, Request, Route, get, handler};
use poem_openapi::OpenApiService;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{TargetId, UserId, UserSessionId};
use warpgate_common_http::SessionAuthorization;
use warpgate_common_http::auth::UnauthenticatedRequestContext;

use crate::common::{
    BoundSessionAuthorization, SessionExt, authorize_session, inject_request_authorization,
    page_auth, session_cookie_config, step_up_applies_to,
};
use crate::session::{SESSION_ID_SESSION_KEY, SessionStore};
use crate::session_storage::SharedSessionStorage;
use crate::step_up::StepUpSessionExt;
use crate::test_db::{
    browser_session_stored, insert_bound_target, insert_user, memory_db, services,
    user_session_open,
};

const HOST: &str = "warpgate.test";
/// The own host of a target, served to its target-host sessions.
const BOUND_HOST: &str = "vm.warpgate.test";
const ALICE: Uuid = Uuid::from_u128(0xa11ce);

/// The gateway API operations a stale session may still call: the login page
/// and the SSO round trip it needs, logout and info. Anything not named here
/// must be refused to a stale session.
const GATEWAY_EXEMPT: &[&str] = &[
    "GET /info",
    "POST /auth/login",
    "POST /auth/otp",
    "POST /auth/logout",
    "POST /auth/sign-out",
    "GET /auth/state",
    "DELETE /auth/state",
    "GET /sso/providers",
    "GET /sso/providers/{name}/start",
    "GET /sso/auto-start",
    "GET /sso/return",
    "POST /sso/return",
    "POST /sso/logout",
    // Deprecated: answers 405 and touches no session.
    "GET /sso/logout",
];

/// Every `METHOD /path` operation of an OpenAPI spec.
fn operations<T: poem_openapi::OpenApi>(api: T) -> BTreeSet<(String, String)> {
    let spec = OpenApiService::new(api, "test", "0").spec();
    let spec: serde_json::Value = serde_json::from_str(&spec).unwrap();
    let mut out = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, _) in item.as_object().unwrap() {
            if matches!(
                method.as_str(),
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            ) {
                out.insert((method.to_ascii_uppercase(), path.clone()));
            }
        }
    }
    assert!(!out.is_empty());
    out
}

/// The request path for an operation path, every `{param}` filled in.
fn concrete(prefix: &str, path: &str) -> String {
    let filled = path
        .split('/')
        .map(|seg| if seg.starts_with('{') { "x" } else { seg })
        .collect::<Vec<_>>()
        .join("/");
    format!("{prefix}{filled}")
}

/// Walks the gateway API's operations: each is gated or named in
/// `GATEWAY_EXEMPT`, and `GATEWAY_EXEMPT` names nothing that does not exist.
#[test]
fn every_gateway_api_operation_is_gated_or_named_exempt() {
    let ops = operations(crate::api::get());
    let exempt: BTreeSet<String> = GATEWAY_EXEMPT.iter().map(|s| (*s).to_owned()).collect();
    let mut seen_exempt = BTreeSet::new();
    for (method, path) in &ops {
        let key = format!("{method} {path}");
        let m = Method::from_bytes(method.as_bytes()).unwrap();
        for prefix in ["/@warpgate/api", "/_warpgate/api"] {
            let gated = step_up_applies_to(&m, &concrete(prefix, path));
            assert_eq!(
                gated,
                !exempt.contains(&key),
                "{key} on {prefix}: gated={gated}, but exempt-listed={}",
                exempt.contains(&key)
            );
        }
        if exempt.contains(&key) {
            seen_exempt.insert(key);
        }
    }
    assert_eq!(
        seen_exempt, exempt,
        "GATEWAY_EXEMPT names an operation the API does not have"
    );
    // The two routes the finding named.
    for key in [
        "POST /profile/api-tokens",
        "POST /ticket-requests/{id}/activate",
    ] {
        assert!(
            ops.iter().any(|(m, p)| format!("{m} {p}") == key),
            "{key} is no longer in the API; update this test"
        );
        assert!(!exempt.contains(key));
    }
}

/// Every admin API operation is gated; nothing there is exempt.
#[test]
fn every_admin_api_operation_is_gated() {
    for (method, path) in operations(warpgate_admin::api::get()) {
        let m = Method::from_bytes(method.as_bytes()).unwrap();
        assert!(
            step_up_applies_to(&m, &concrete("/@warpgate/admin/api", &path)),
            "{method} {path} is exempt from the SSO re-check"
        );
    }
}

/// Unknown paths on the surface are gated (fail closed), and paths off the
/// surface are left to the page gate.
#[test]
fn paths_not_on_the_allow_list_are_gated() {
    for (method, path, gated) in [
        (Method::GET, "/@warpgate/api/not-a-route", true),
        (Method::POST, "/@warpgate/api/info", true),
        (Method::GET, "/@warpgate/api/info/", true),
        (
            Method::GET,
            "/@warpgate/api/info/../profile/api-tokens",
            true,
        ),
        (Method::GET, "/@warpgate/api/auth/state/some-id", true),
        (
            Method::POST,
            "/@warpgate/api/sso/providers/a/backchannel-logout",
            true,
        ),
        (Method::GET, "/@warpgate/api/info", false),
        (Method::GET, "/not-warpgate", false),
    ] {
        assert_eq!(step_up_applies_to(&method, path), gated, "{method} {path}");
    }
}

/// Signs the browser in as alice, as a completed login leaves it.
#[handler]
async fn as_user(req: &Request, ctx: Data<&UnauthenticatedRequestContext>) -> poem::Result<()> {
    authorize_session(
        req,
        ctx.0,
        AuthStateUserInfo {
            id: UserId(ALICE),
            username: "alice".into(),
        },
    )
    .await?;
    Ok(())
}

/// Stamps the session with a just-now SSO, as an SSO return does.
#[handler]
fn stamp_now(session: &Session) {
    session.set_last_sso_at(OffsetDateTime::now_utc());
}

#[handler]
fn auth_kind(session: &Session) -> &'static str {
    match session.get_auth() {
        Some(SessionAuthorization::User { .. }) => "user",
        Some(SessionAuthorization::Ticket { .. }) => "ticket",
        None => "none",
    }
}

#[derive(serde::Deserialize)]
struct Bound {
    target: TargetId,
    session: UserSessionId,
    /// How long ago the sign-in the session carries was made; none without.
    signed_in_secs_ago: Option<i64>,
}

/// Gives the browser alice's session on [`BOUND_HOST`], as a redeemed handoff
/// leaves it: it shares the user session of her control-plane sign-in.
#[handler]
fn as_bound(session: &Session, Query(bound): Query<Bound>) {
    session.set(SESSION_ID_SESSION_KEY, bound.session);
    session.set_bound_auth(BoundSessionAuthorization {
        user_id: UserId(ALICE),
        username: "alice".into(),
        target_id: bound.target,
        hostname: BOUND_HOST.into(),
    });
    if let Some(secs) = bound.signed_in_secs_ago {
        session.set_last_sso_at(OffsetDateTime::now_utc() - time::Duration::seconds(secs));
    }
}

#[handler]
fn session_id(session: &Session) -> String {
    session
        .get_session_id()
        .expect("a user session")
        .0
        .to_string()
}

/// A proxied page, behind the login wall.
#[handler]
fn page() -> &'static str {
    "page"
}

/// The real gate (`inject_request_authorization`) in front of the real
/// gateway API, wired as `lib.rs` wires them.
async fn app(step_up_http: Option<Duration>) -> impl Endpoint {
    app_on(memory_db().await, step_up_http).await
}

async fn app_on(db: sea_orm::DatabaseConnection, step_up_http: Option<Duration>) -> impl Endpoint {
    insert_user(&db, UserId(ALICE), "alice").await;
    let services = services(db.clone()).await;
    {
        let mut config = services.config.lock().await;
        config.store.external_host = Some(HOST.into());
        config.store.http.external_port = Some(443);
        if let Some(http) = step_up_http {
            config.store.step_up_interval = Some(warpgate_common::StepUpIntervalConfig {
                http: Some(http),
                ..Default::default()
            });
        }
    }
    let ctx = UnauthenticatedRequestContext::new(services).await;
    let storage = SharedSessionStorage::new(db);
    let api = OpenApiService::new(crate::api::get(), "test", "0").server("/@warpgate/api");
    Route::new()
        .nest("/@warpgate/api", api)
        .at("/as-user", get(as_user))
        .at("/stamp-now", get(stamp_now))
        .at("/kind", get(auth_kind))
        .at("/as-bound", get(as_bound))
        .at("/session-id", get(session_id))
        .at("/page", page_auth(get(page)))
        .around(inject_request_authorization)
        .around(move |ep, req| async move {
            let sm = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(&req)
                .await?
                .clone();
            let req = { sm.lock().await.process_request(req).await? };
            ep.call(req).await
        })
        .data(SessionStore::new())
        .data(ctx)
        .data(storage.clone())
        .with(ServerSession::new(session_cookie_config(), storage))
}

struct Browser<E: Endpoint> {
    cli: TestClient<E>,
    cookie: Option<String>,
}

/// Sends the request with the browser's cookie and keeps any it sets. A free
/// function over the cookie field, so the client stays borrowed while it runs.
async fn send<E: Endpoint>(
    cookie: &mut Option<String>,
    mut req: poem::test::TestRequestBuilder<'_, E>,
) -> TestResponse {
    req = req.header("host", HOST);
    if let Some(c) = cookie.as_deref() {
        req = req.header("cookie", c);
    }
    let resp = req.send().await;
    if let Some(set) = resp
        .0
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
    {
        *cookie = Some(set.to_owned());
    }
    resp
}

impl<E: Endpoint> Browser<E> {
    fn new(app: E) -> Self {
        Self {
            cli: TestClient::new(app),
            cookie: None,
        }
    }

    async fn get(&mut self, path: &str) -> StatusCode {
        let req = self.cli.get(path);
        send(&mut self.cookie, req).await.0.status()
    }

    async fn post(&mut self, path: &str) -> StatusCode {
        let req = self.cli.post(path).body_json(&serde_json::json!({}));
        send(&mut self.cookie, req).await.0.status()
    }

    async fn kind(&mut self) -> String {
        let req = self.cli.get("/kind");
        send(&mut self.cookie, req)
            .await
            .0
            .into_body()
            .into_string()
            .await
            .unwrap()
    }

    /// A signed-in browser; its session has no SSO stamp unless `fresh`.
    async fn signed_in(app: E, fresh: bool) -> Self {
        let mut b = Self::new(app);
        assert_eq!(b.get("/as-user").await, StatusCode::OK);
        if fresh {
            assert_eq!(b.get("/stamp-now").await, StatusCode::OK);
        }
        assert_eq!(b.kind().await, "user");
        b
    }
}

const MINT: &str = "/@warpgate/api/profile/api-tokens";
const API_TOKENS: &str = MINT;
const ACTIVATE: &str =
    "/@warpgate/api/ticket-requests/00000000-0000-0000-0000-000000000001/activate";
const HOUR: Option<Duration> = Some(Duration::from_secs(3600));

/// A stale session cannot mint a user API token, and is logged out by the
/// refusal; a fresh one reaches the handler.
#[tokio::test]
async fn a_stale_session_cannot_mint_an_api_token() {
    let mut b = Browser::signed_in(app(HOUR).await, false).await;
    assert_eq!(b.post(MINT).await, StatusCode::UNAUTHORIZED);
    assert_eq!(b.kind().await, "none", "the refusal ends the login");

    let mut b = Browser::signed_in(app(HOUR).await, true).await;
    assert_ne!(b.post(MINT).await, StatusCode::UNAUTHORIZED);
    assert_eq!(b.kind().await, "user");
}

/// A stale session cannot activate a ticket request; a fresh one reaches the
/// handler (which answers 404 for an id that does not exist).
#[tokio::test]
async fn a_stale_session_cannot_activate_a_ticket_request() {
    let mut b = Browser::signed_in(app(HOUR).await, false).await;
    assert_eq!(b.post(ACTIVATE).await, StatusCode::UNAUTHORIZED);
    assert_eq!(b.kind().await, "none");

    let mut b = Browser::signed_in(app(HOUR).await, true).await;
    assert_eq!(b.post(ACTIVATE).await, StatusCode::NOT_FOUND);
}

/// Reads of the session API are gated too, not only writes.
#[tokio::test]
async fn a_stale_session_cannot_read_its_api_tokens() {
    let mut b = Browser::signed_in(app(HOUR).await, false).await;
    assert_eq!(
        b.get("/@warpgate/api/profile/api-tokens").await,
        StatusCode::UNAUTHORIZED
    );
}

/// `app` as another node reaches it: `peer` says whether the connection shows
/// that, and the request has the headers of one passed on for alice either way.
fn passed_on(app: impl Endpoint, peer: bool) -> impl Endpoint {
    app.before(move |mut req: Request| async move {
        for (name, value) in [
            ("x-warpgate-cluster-node", Uuid::from_u128(7).to_string()),
            ("x-warpgate-cluster-identity", ALICE.to_string()),
        ] {
            req.headers_mut().insert(name, value.parse().unwrap());
        }
        if peer {
            req.extensions_mut()
                .insert(warpgate_common_http::ClusterPeer {
                    node_id: warpgate_common::NodeId(Uuid::from_u128(7)),
                });
        }
        Ok(req)
    })
}

/// A request that another node passes on names the user and brings no session, so
/// it has no stamp. That node has run the gate already, and here it goes on.
#[tokio::test]
async fn a_request_another_node_passes_on_is_not_refused() {
    for interval in [None, HOUR] {
        let mut b = Browser::new(passed_on(app(interval).await, true));
        assert_eq!(b.get(API_TOKENS).await, StatusCode::OK, "{interval:?}");
    }
}

/// Only the connection shows that a request comes from another node. One from
/// outside with the headers of a request passed on is checked like any other,
/// and without a session it is nobody's.
#[tokio::test]
async fn a_request_from_outside_that_says_it_was_passed_on_is_still_refused() {
    let mut b = Browser::new(passed_on(app(HOUR).await, false));
    assert_eq!(b.get(API_TOKENS).await, StatusCode::UNAUTHORIZED);

    assert_eq!(b.get("/as-user").await, StatusCode::OK);
    assert_eq!(b.kind().await, "user");
    assert_eq!(b.get(API_TOKENS).await, StatusCode::UNAUTHORIZED);
    assert_eq!(b.kind().await, "none", "the refusal ends the login");
}

/// Login, info and logout stay open to a stale session, and do not end it.
#[tokio::test]
async fn login_info_and_logout_stay_open_to_a_stale_session() {
    let mut b = Browser::signed_in(app(HOUR).await, false).await;
    assert_ne!(b.get("/@warpgate/api/info").await, StatusCode::UNAUTHORIZED);
    assert_ne!(
        b.get("/@warpgate/api/auth/state").await,
        StatusCode::UNAUTHORIZED
    );
    assert_ne!(
        b.post("/@warpgate/api/auth/login").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        b.kind().await,
        "user",
        "an open route does not end the login"
    );
    assert_ne!(
        b.post("/@warpgate/api/auth/logout").await,
        StatusCode::UNAUTHORIZED
    );
}

/// With step-up off nothing is refused, stamp or no stamp.
#[tokio::test]
async fn with_step_up_off_a_session_without_a_stamp_is_not_refused() {
    let mut b = Browser::signed_in(app(None).await, false).await;
    assert_eq!(b.post(ACTIVATE).await, StatusCode::NOT_FOUND);
}

/// alice's control-plane browser session and one on [`BOUND_HOST`] that
/// shares its user session.
struct TwoHosts<E: Endpoint> {
    cli: TestClient<E>,
    db: sea_orm::DatabaseConnection,
    user_session: UserSessionId,
    control: String,
    bound: String,
}

impl<E: Endpoint> TwoHosts<E> {
    async fn get(&self, path: &str, host: &str, cookie: Option<&str>) -> TestResponse {
        let mut req = self.cli.get(path).header("host", host);
        if let Some(cookie) = cookie {
            req = req.header("cookie", cookie);
        }
        req.send().await
    }

    async fn page(&self, host: &str, cookie: &str) -> StatusCode {
        self.get("/page", host, Some(cookie)).await.0.status()
    }
}

/// `control_fresh`: whether the control plane's session has a just-now SSO
/// stamp, or none. `bound_secs_ago`: the age of the target-host session's.
async fn two_hosts(control_fresh: bool, bound_secs_ago: i64) -> TwoHosts<impl Endpoint> {
    let db = memory_db().await;
    let target = insert_bound_target(&db, BOUND_HOST).await;
    let browser = Browser::signed_in(app_on(db.clone(), HOUR).await, control_fresh).await;
    let mut hosts = TwoHosts {
        cli: browser.cli,
        db,
        user_session: UserSessionId(Uuid::nil()),
        control: browser.cookie.expect("the sign-in sets a cookie"),
        bound: String::new(),
    };
    let id = hosts
        .get("/session-id", HOST, Some(&hosts.control))
        .await
        .0
        .into_body()
        .into_string()
        .await
        .unwrap();
    hosts.user_session = UserSessionId(id.parse().unwrap());
    let seeded = hosts
        .get(
            &format!("/as-bound?target={target}&session={id}&signed_in_secs_ago={bound_secs_ago}"),
            BOUND_HOST,
            None,
        )
        .await;
    seeded.assert_status_is_ok();
    hosts.bound = seeded
        .0
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .expect("the target host sets a cookie of its own")
        .to_owned();
    assert_ne!(hosts.bound, hosts.control);
    hosts
}

/// A stale session on a target's own host is dropped alone: any page on that
/// host can make the browser send a request there, and must not be able to
/// sign the user out of Warpgate and of every other host with it.
#[tokio::test]
async fn a_stale_target_host_session_is_dropped_and_the_sign_in_goes_on() {
    let hosts = two_hosts(true, 7200).await;
    assert_eq!(
        hosts.page(BOUND_HOST, &hosts.bound).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        !browser_session_stored(&hosts.db, &hosts.bound).await,
        "the stale target-host session is still stored"
    );
    assert!(
        user_session_open(&hosts.db, hosts.user_session).await,
        "the shared sign-in was ended"
    );
    assert!(browser_session_stored(&hosts.db, &hosts.control).await);
    assert_eq!(hosts.page(HOST, &hosts.control).await, StatusCode::OK);
}

/// A stale control-plane session still ends the whole sign-in, and with it
/// the target-host session that shares it, fresh as that one is.
#[tokio::test]
async fn a_stale_control_plane_session_ends_the_sign_in_on_every_host() {
    let hosts = two_hosts(false, 10).await;
    assert_eq!(
        hosts.page(BOUND_HOST, &hosts.bound).await,
        StatusCode::OK,
        "a fresh target-host session is served"
    );

    assert_eq!(
        hosts.page(HOST, &hosts.control).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        !user_session_open(&hosts.db, hosts.user_session).await,
        "the refusal ends the login"
    );
    assert_eq!(
        hosts.page(BOUND_HOST, &hosts.bound).await,
        StatusCode::UNAUTHORIZED
    );
}
