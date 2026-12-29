//! The public bypass: who gets past the sign-in, as whom, and what the target
//! is told about them.

use std::sync::Arc;

use poem::session::ServerSession;
use poem::test::{TestClient, TestResponse};
use poem::web::Path;
use poem::{Endpoint, EndpointExt, Route, get, handler};
use sea_orm::{ActiveModelTrait, ConnectionTrait, DatabaseConnection, Set};
use warpgate_common::{Secret, TargetHTTPOptions, TargetOptions, Tls};
use warpgate_db_entities::Target::TargetKind;

use super::*;
use crate::common::{
    BoundSessionAuthorization, inject_request_authorization, page_auth, session_cookie_config,
};
use crate::middleware::ticket::{TicketMiddleware, TicketSessionKey, ticket_session_key};
use crate::proxy::{upstream_headers_for_test, upstream_headers_with_options_for_test};
use crate::session::{SESSION_ID_SESSION_KEY, SessionStore};
use crate::session_storage::SharedSessionStorage;
use crate::test_db::{insert_open_user_session, insert_user, memory_db, services};

const HOST: &str = "vm1.warp.example";
const TARGET: TargetId = TargetId(Uuid::from_u128(7));
const OTHER_TARGET: TargetId = TargetId(Uuid::from_u128(8));
const TICKET: Uuid = Uuid::from_u128(5);
const NOBODY: UserId = UserId(Uuid::nil());
const ADMIN_TOKEN: &str = "the-admin-token";

fn user_id_of(name: &str) -> UserId {
    UserId(Uuid::from_u128(match name {
        "alice" => 1,
        "bob" => 2,
        _ => 99,
    }))
}

fn target(public: bool, require_approval: bool) -> Target {
    Target {
        id: TARGET,
        name: "t".into(),
        description: String::new(),
        allow_roles: vec![],
        options: TargetOptions::Http(TargetHTTPOptions {
            url: "http://upstream:80".into(),
            tls: Tls::default(),
            headers: Default::default(),
            external_host: Some(HOST.into()),
            single_websocket: false,
            path_allowlist: None,
            websocket_paths: None,
            signed_statement: false,
            sign_out_return: None,
            public,
            unix_socket: None,
        }),
        rate_limit_bytes_per_second: None,
        group_id: None,
        ticket_max_duration_seconds: None,
        ticket_requests_disabled: false,
        ticket_require_approval: false,
        require_approval,
        ticket_max_uses: None,
        provider: None,
    }
}

fn user(name: &str) -> SessionAuthorization {
    SessionAuthorization::User {
        user_id: user_id_of(name),
        username: name.into(),
    }
}

fn ticket(name: &str, target_id: TargetId) -> SessionAuthorization {
    SessionAuthorization::Ticket {
        user_id: user_id_of(name),
        username: name.into(),
        target_id,
        ticket_id: Some(TICKET),
    }
}

fn user_token() -> RequestAuthorization {
    RequestAuthorization::UserToken {
        user_id: user_id_of("alice"),
        username: "alice".into(),
    }
}

/// A session handed off to `name` for `target_id` on `hostname`.
fn handed_off(name: &str, target_id: TargetId, hostname: &str) -> Session {
    let session = Session::default();
    session.set_bound_auth(BoundSessionAuthorization {
        user_id: user_id_of(name),
        username: name.into(),
        target_id,
        hostname: hostname.into(),
    });
    session
}

// Who gets past the sign-in.

#[test]
fn anonymous_on_public_target_bypasses() {
    assert_eq!(
        decide_public_target_access(Some(&target(true, false)), None),
        Decision::Bypass
    );
}

#[test]
fn a_session_or_a_ticket_on_public_target_bypasses() {
    for auth in [user("alice"), ticket("alice", TARGET)] {
        let auth = RequestAuthorization::Session(auth);
        assert_eq!(
            decide_public_target_access(Some(&target(true, false)), Some(&auth)),
            Decision::Bypass
        );
    }
}

#[test]
fn user_and_cluster_tokens_on_public_target_rejected_401() {
    for auth in [user_token(), RequestAuthorization::ClusterPeer] {
        assert_eq!(
            decide_public_target_access(Some(&target(true, false)), Some(&auth)),
            Decision::Reject401,
            "{auth:?}"
        );
    }
}

#[test]
fn a_target_that_is_not_public_or_not_there_is_not_applicable() {
    for auth in [
        None,
        Some(RequestAuthorization::Session(user("alice"))),
        Some(user_token()),
        Some(RequestAuthorization::AdminToken),
    ] {
        for target in [Some(target(false, false)), Some(target(true, true)), None] {
            assert_eq!(
                decide_public_target_access(target.as_ref(), auth.as_ref()),
                Decision::NotApplicable,
                "{auth:?}"
            );
        }
    }
}

// The same, through the sign-in gate as `lib.rs` wraps the catchall in it.

async fn stored_target(
    db: &DatabaseConnection,
    id: TargetId,
    external_host: &str,
    public: bool,
    require_approval: bool,
) {
    warpgate_db_entities::Target::ActiveModel {
        id: Set(id),
        name: Set(format!("target-{id}")),
        description: Set(String::new()),
        kind: Set(TargetKind::Http),
        options: Set(serde_json::json!({
            "http": {"url": "http://h", "external_host": external_host, "public": public}
        })),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        ticket_max_uses: Set(None),
        require_approval: Set(require_approval),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
}

/// Stands in for the catchall: writes to the session it is handed, as the
/// catchall does, and reports whom the target is told of (`username/type`,
/// `-` for one not sent), whom the request is authorized as, and how often
/// this session was here.
#[handler]
async fn proxied(
    req: &Request,
    session: &Session,
    ctx: Data<&AuthenticatedRequestContext>,
) -> String {
    let visits = session.get::<u32>("visits").unwrap_or(0) + 1;
    session.set("visits", visits);
    session.set_target_name("t".into());

    let headers = upstream_headers_for_test(req).await;
    let sent = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("-")
            .to_owned()
    };
    let RequestAuthorization::Session(auth) = &ctx.auth else {
        return "not a session".into();
    };
    format!(
        "{}/{} as {}, visit {visits}",
        sent("x-warpgate-username"),
        sent("x-warpgate-authentication-type"),
        auth.username()
    )
}

/// Leaves the browser on a session handed off for [`TARGET`] on [`HOST`].
/// Such a session counts only while the sign-in behind it is open, so one is
/// opened for it.
#[handler]
async fn hand_off(
    Path(name): Path<String>,
    session: &Session,
    ctx: Data<&UnauthenticatedRequestContext>,
) {
    let sign_in = insert_open_user_session(&ctx.services().db, user_id_of(&name)).await;
    session.set(SESSION_ID_SESSION_KEY, sign_in);
    session.set_bound_auth(BoundSessionAuthorization {
        user_id: user_id_of(&name),
        username: name,
        target_id: TARGET,
        hostname: HOST.into(),
    });
}

async fn app(db: &DatabaseConnection) -> impl Endpoint + use<> {
    let mut services = services(db.clone()).await;
    services.admin_token = Arc::new(Some(Secret::new(ADMIN_TOKEN.into())));
    let ctx = UnauthenticatedRequestContext::new(services).await;
    Route::new()
        .at("/hand-off/:name", get(hand_off))
        .nest_no_strip("/", page_auth(proxied).around(inject_request_authorization))
        .data(SessionStore::new())
        .data(SharedSessionStorage::new(db.clone()))
        .data(ctx)
        .with(ServerSession::new(
            session_cookie_config(),
            SharedSessionStorage::new(db.clone()),
        ))
}

async fn visit(
    cli: &TestClient<impl Endpoint>,
    host: &str,
    path: &str,
    headers: &[(&'static str, &str)],
) -> TestResponse {
    let mut req = cli.get(path).header("host", host);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    req.send().await
}

const SERVED_AS_PUBLIC: &str = "-/- as <public>, visit 1";

fn cookie_pair(resp: &TestResponse) -> Option<String> {
    let value = resp.0.headers().get("set-cookie")?.to_str().ok()?;
    value.split(';').next().map(str::to_owned)
}

/// Every anonymous request is served, none sets a cookie, and nothing written
/// to one request's session is there on the next.
#[tokio::test]
async fn anonymous_public_requests_succeed_twice_without_a_cookie_or_identity() {
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    let cli = TestClient::new(app(&db).await);
    for _ in 0..2 {
        let resp = visit(&cli, HOST, "/some/page", &[]).await;
        resp.assert_status_is_ok();
        resp.assert_header_is_not_exist("set-cookie");
        resp.assert_text(SERVED_AS_PUBLIC).await;
    }
}

/// Visitors handed off to the target are each named, on their own session.
#[tokio::test]
async fn handed_off_visitors_each_keep_their_own_identity_and_session() {
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    let cli = TestClient::new(app(&db).await);
    let mut cookies = Vec::new();
    for name in ["alice", "bob"] {
        insert_user(&db, user_id_of(name), name).await;
        let resp = visit(&cli, HOST, &format!("/hand-off/{name}"), &[]).await;
        cookies.push((name, cookie_pair(&resp).unwrap()));
    }
    for visits in 1..=2 {
        for (name, cookie) in &cookies {
            let resp = visit(&cli, HOST, "/", &[("cookie", cookie)]).await;
            resp.assert_status_is_ok();
            resp.assert_text(format!("{name}/user as {name}, visit {visits}"))
                .await;
        }
    }
}

/// A ticket link signs its visitor in on a public target too, and the cookie it
/// sets keeps them signed in: the target is told of the same user, on the same
/// session, on the later requests that carry no ticket.
#[tokio::test]
async fn a_ticket_links_cookie_keeps_its_user_on_a_public_target() {
    const SECRET: &str = "t1cket-for-public-target";
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    insert_user(&db, user_id_of("alice"), "alice").await;
    warpgate_db_entities::Ticket::ActiveModel {
        id: Set(TICKET),
        secret_hash: Set(warpgate_common::helpers::hash::hash_secret(SECRET)),
        user_id: Set(user_id_of("alice")),
        description: Set(String::new()),
        target_id: Set(TARGET),
        uses_left: Set(Some(1)),
        origin: Set(warpgate_db_entities::Ticket::TicketOrigin::AdminIssued),
        expiry: Set(None),
        created: Set(time::OffsetDateTime::now_utc()),
    }
    .insert(&db)
    .await
    .unwrap();

    let ctx = UnauthenticatedRequestContext::new(services(db.clone()).await).await;
    let storage = SharedSessionStorage::new(db.clone());
    let cli = TestClient::new(
        Route::new()
            .nest_no_strip("/", page_auth(proxied).around(inject_request_authorization))
            .with(TicketMiddleware::new())
            .data(SessionStore::new())
            .data(storage.clone())
            .data(ctx)
            .with(ServerSession::new(session_cookie_config(), storage)),
    );

    let resp = cli
        .get("/")
        .query("warpgate-ticket", &SECRET)
        .header("host", HOST)
        .send()
        .await;
    resp.assert_status_is_ok();
    let cookie = cookie_pair(&resp).expect("the ticket sets a cookie");
    resp.assert_text("alice/ticket as alice, visit 1").await;
    for visits in 2..=3 {
        let resp = visit(&cli, HOST, "/", &[("cookie", &cookie)]).await;
        resp.assert_status_is_ok();
        resp.assert_text(format!("alice/ticket as alice, visit {visits}"))
            .await;
    }
    // Without the cookie the visitor is nobody.
    let resp = visit(&cli, HOST, "/", &[]).await;
    resp.assert_text(SERVED_AS_PUBLIC).await;
}

#[tokio::test]
async fn admin_token_on_public_target_rejected_401() {
    assert_eq!(
        decide_public_target_access(
            Some(&target(true, false)),
            Some(&RequestAuthorization::AdminToken)
        ),
        Decision::Reject401
    );

    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    let cli = TestClient::new(app(&db).await);
    visit(&cli, HOST, "/", &[("x-warpgate-token", ADMIN_TOKEN)])
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

/// A token Warpgate does not accept is refused like one it does: the answer
/// does not tell them apart, and is never the anonymous page.
#[tokio::test]
async fn an_unknown_token_on_a_public_target_is_refused_too() {
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    let cli = TestClient::new(app(&db).await);
    visit(&cli, HOST, "/", &[("x-warpgate-token", "unknown")])
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

/// One approval must not let every anonymous visitor in.
#[tokio::test]
async fn public_target_requiring_approval_is_not_bypassed() {
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, true).await;
    let cli = TestClient::new(app(&db).await);
    visit(&cli, HOST, "/", &[])
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn turning_public_off_takes_effect_on_the_next_request() {
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    let cli = TestClient::new(app(&db).await);
    visit(&cli, HOST, "/", &[]).await.assert_status_is_ok();

    db.execute_unprepared("UPDATE targets SET options = replace(options, 'true', 'false')")
        .await
        .unwrap();
    visit(&cli, HOST, "/", &[])
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

/// The target cannot be read, or its hostname is not its alone: the request is
/// refused, not served.
#[tokio::test]
async fn a_failing_public_lookup_refuses_the_request() {
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    let cli = TestClient::new(app(&db).await);
    visit(&cli, HOST, "/", &[]).await.assert_status_is_ok();

    stored_target(&db, OTHER_TARGET, &format!("{HOST}:3000"), true, false).await;
    visit(&cli, HOST, "/", &[])
        .await
        .assert_status(StatusCode::INTERNAL_SERVER_ERROR);

    db.execute_unprepared("DROP TABLE targets").await.unwrap();
    visit(&cli, HOST, "/", &[])
        .await
        .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
}

/// The port is part of the binding, except a default one the client spells out.
#[tokio::test]
async fn finds_http_target_by_exact_host_with_port() {
    const PORT_HOST: &str = "vm2.warp.example:3000";
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    stored_target(&db, OTHER_TARGET, PORT_HOST, true, false).await;
    let cli = TestClient::new(app(&db).await);
    for (host, status) in [
        (PORT_HOST, StatusCode::OK),
        ("vm2.warp.example:8080", StatusCode::UNAUTHORIZED),
        ("vm2.warp.example", StatusCode::UNAUTHORIZED),
        (HOST, StatusCode::OK),
        ("vm1.warp.example:443", StatusCode::OK),
        ("vm1.warp.example:8443", StatusCode::UNAUTHORIZED),
        ("other.warp.example", StatusCode::UNAUTHORIZED),
    ] {
        let resp = visit(&cli, host, "/", &[]).await;
        assert_eq!(resp.0.status(), status, "{host}");
    }
}

/// Warpgate's own paths never get past the sign-in, even if one were routed to
/// the catchall; a path that only looks like one is the target's.
#[tokio::test]
async fn warpgate_management_paths_are_guarded() {
    let db = memory_db().await;
    stored_target(&db, TARGET, HOST, true, false).await;
    let cli = TestClient::new(app(&db).await);
    for (path, status) in [
        ("/@warpgate", StatusCode::UNAUTHORIZED),
        ("/@warpgate/", StatusCode::UNAUTHORIZED),
        ("/@warpgate/admin/index.html", StatusCode::UNAUTHORIZED),
        ("/@warpgate/api/openapi.json", StatusCode::UNAUTHORIZED),
        ("/_warpgate", StatusCode::UNAUTHORIZED),
        ("/_warpgate/admin", StatusCode::UNAUTHORIZED),
        ("/", StatusCode::OK),
        ("/webhooks/incoming", StatusCode::OK),
        ("/atwarpgate", StatusCode::OK),
        ("/some/@warpgate/nested", StatusCode::OK),
        ("/_warp/something", StatusCode::OK),
    ] {
        let resp = visit(&cli, HOST, path, &[]).await;
        assert_eq!(resp.0.status(), status, "{path}");
    }
}

// As whom, and what the target is told.

fn request_on(session: Session, headers: &[(&str, &str)]) -> Request {
    let mut builder = Request::builder();
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut req = builder.finish();
    // The builder silently drops a header it cannot parse.
    assert_eq!(req.headers().len(), headers.len(), "{headers:?}");
    req.extensions_mut().insert(session);
    req
}

/// The request, its authorization, and the `x-warpgate-*` headers the target
/// gets.
type Served = (Request, SessionAuthorization, Vec<(String, String)>);

/// [`onto_public_target_session`] on the public [`TARGET`].
async fn served(req: Request, accepted: Option<SessionAuthorization>) -> Served {
    let accepted = accepted.map(RequestAuthorization::Session);
    let (req, auth) =
        onto_public_target_session(req, &target(true, false), accepted.as_ref()).unwrap();
    let mut sent: Vec<_> = upstream_headers_for_test(&req)
        .await
        .iter()
        // Some servers read `_` in a header name as `-`.
        .filter(|(name, _)| name.as_str().replace('_', "-").starts_with("x-warpgate-"))
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    sent.sort();
    (req, auth, sent)
}

fn identity(username: &str, kind: &str) -> Vec<(String, String)> {
    vec![
        ("x-warpgate-authentication-type".into(), kind.into()),
        ("x-warpgate-username".into(), username.into()),
    ]
}

fn session_key(req: &Request) -> Option<TicketSessionKey> {
    ticket_session_key(req, req.extensions().get::<Session>().unwrap())
}

fn as_ticket(auth: &SessionAuthorization) -> Option<TicketSessionKey> {
    match auth {
        SessionAuthorization::Ticket {
            user_id,
            target_id,
            ticket_id,
            ..
        } => Some((*user_id, *target_id, *ticket_id)),
        SessionAuthorization::User { .. } => None,
    }
}

/// The request runs on the shared `<public>` session and names no one.
#[track_caller]
fn assert_public((req, auth, sent): &Served, case: &str) {
    assert!(is_public_session_authorization(auth), "{case}: {auth:?}");
    assert_eq!(auth.username(), PUBLIC_USERNAME, "{case}");
    assert_eq!(session_key(req), Some((NOBODY, TARGET, None)), "{case}");
    assert_eq!(sent, &vec![], "{case}");
}

/// A visitor is named by what was accepted for the request, never by what
/// their session holds; and a session is not written to.
#[tokio::test]
async fn a_session_not_accepted_here_names_no_one() {
    let holding = |auth: SessionAuthorization| {
        let session = Session::default();
        session.set_auth(auth);
        session
    };
    for (held, case) in [
        (holding(user("alice")), "control-plane sign-in"),
        (holding(ticket("alice", TARGET)), "ticket"),
        (handed_off("alice", TARGET, HOST), "handed off"),
    ] {
        for accepted in [None, Some(user("bob")), Some(ticket("bob", TARGET))] {
            let before = held.entries();
            let served = served(request_on(held.clone(), &[]), accepted).await;
            assert_public(&served, case);
            assert_eq!(held.entries(), before, "{case}");
        }
    }
}

/// Only a session handed off for this target on this host names a signed-in
/// user: not a control-plane sign-in, even an accepted one, nor a session
/// handed off for another target or host.
#[tokio::test]
async fn only_a_session_handed_off_for_this_target_names_its_user() {
    let control_plane = Session::default();
    control_plane.set_auth(user("alice"));
    for (held, case) in [
        (control_plane, "control-plane sign-in"),
        (handed_off("alice", OTHER_TARGET, HOST), "another target"),
        (
            handed_off("alice", TARGET, "vm2.warp.example"),
            "another host",
        ),
    ] {
        assert_public(
            &served(request_on(held, &[]), Some(user("alice"))).await,
            case,
        );
    }

    let here = request_on(handed_off("alice", TARGET, HOST), &[]);
    let (req, auth, sent) = served(here, Some(user("alice"))).await;
    assert_eq!(as_ticket(&auth), Some((user_id_of("alice"), TARGET, None)));
    assert_eq!(session_key(&req), None);
    assert_eq!(sent, identity("alice", "user"));
}

/// As `TicketMiddleware` leaves a request: a header ticket on a temporary
/// session, a query ticket on the cookie session.
fn ticket_request(auth: &SessionAuthorization, from_header: bool) -> Request {
    let session = Session::default();
    session.set_auth(auth.clone());
    let mut req = request_on(session, &[]);
    if from_header {
        req.set_data(TemporaryTicketSession);
    }
    req
}

#[tokio::test]
async fn a_ticket_for_the_public_target_goes_upstream_as_its_user() {
    for from_header in [true, false] {
        let held = ticket("alice", TARGET);
        let (req, auth, sent) = served(ticket_request(&held, from_header), Some(held)).await;
        assert_eq!(
            as_ticket(&auth),
            Some((user_id_of("alice"), TARGET, Some(TICKET)))
        );
        assert_eq!(sent, identity("alice", "ticket"));
        // It stays on its own session.
        assert_eq!(
            session_key(&req),
            from_header.then_some((user_id_of("alice"), TARGET, Some(TICKET)))
        );
    }
}

/// A ticket for another target, and one that names no user or no ticket.
#[tokio::test]
async fn a_ticket_for_another_target_is_served_as_anonymous() {
    let odd = |user_id, ticket_id| SessionAuthorization::Ticket {
        user_id,
        username: "someone".into(),
        target_id: TARGET,
        ticket_id,
    };
    for held in [
        ticket("alice", OTHER_TARGET),
        odd(NOBODY, Some(TICKET)),
        odd(user_id_of("alice"), None),
    ] {
        for from_header in [true, false] {
            let case = format!("{held:?}, header: {from_header}");
            let served = served(ticket_request(&held, from_header), Some(held.clone())).await;
            assert_public(&served, &case);
        }
    }
}

/// A token next to a session that names no one here is not answered with the
/// anonymous page either.
#[test]
fn a_token_next_to_a_ticket_for_another_target_is_refused() {
    let held = ticket("alice", OTHER_TARGET);
    let session = Session::default();
    session.set_auth(held.clone());
    let req = request_on(session, &[("x-warpgate-token", "any")]);

    let accepted = RequestAuthorization::Session(held);
    let refused =
        onto_public_target_session(req, &target(true, false), Some(&accepted)).unwrap_err();

    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}

/// On a public target without a backend token, a signed-in visitor is named
/// with type `user`, though they are served on a `Ticket` in their name, and a
/// ticket visitor is sent as `ticket` with no name.
#[tokio::test]
async fn a_public_target_without_a_backend_token_names_only_signed_in_visitors() {
    let options = serde_json::from_value(serde_json::json!({
        "url": "http://upstream.example/",
        "public": true,
    }))
    .unwrap();
    let sent = async |req: &Request| {
        let headers = upstream_headers_with_options_for_test(req, &options).await;
        let mut sent: Vec<_> = headers
            .iter()
            .filter(|(name, _)| name.as_str().replace('_', "-").starts_with("x-warpgate-"))
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
            .collect();
        sent.sort();
        sent
    };

    let req = request_on(handed_off("alice", TARGET, HOST), &[]);
    let (req, auth, _) = served(req, Some(user("alice"))).await;
    assert!(matches!(auth, SessionAuthorization::Ticket { .. }));
    assert_eq!(sent(&req).await, identity("alice", "user"));

    let held = ticket("alice", TARGET);
    for from_header in [true, false] {
        let (req, auth, _) = served(ticket_request(&held, from_header), Some(held.clone())).await;
        // Warpgate itself still knows the ticket's user.
        assert_eq!(auth.user_id(), user_id_of("alice"));
        assert_eq!(
            sent(&req).await,
            vec![(
                "x-warpgate-authentication-type".to_owned(),
                "ticket".to_owned()
            )],
            "header: {from_header}"
        );
    }
}

/// An anonymous visit of a public target signs no one in: its throwaway
/// session carries no sign-in time, so the session lifetime gives a WebSocket
/// or stream it opens no deadline.
#[tokio::test]
async fn an_anonymous_public_visit_has_no_session_lifetime() {
    let (req, auth, _) = served(request_on(Session::default(), &[]), None).await;
    assert!(is_public_session_authorization(&auth));
    let session = req.extensions().get::<Session>().unwrap();
    assert!(
        session
            .get_auth()
            .is_some_and(|auth| is_public_session_authorization(&auth))
    );
    assert_eq!(crate::session_storage::session_signed_in_at(session), None);
    let store = SessionStore::new();
    assert_eq!(store.lock().await.session_end(session), None);

    // Positive control: a sign-in on the same kind of session does start a
    // lifetime.
    let signed_in = Session::default();
    signed_in.set_auth(public_session_authorization(TARGET));
    assert!(store.lock().await.session_end(&signed_in).is_some());
}

async fn identity_headers(auth: SessionAuthorization) -> [Option<String>; 2] {
    let session = Session::default();
    session.set_auth(auth);
    let headers = upstream_headers_for_test(&request_on(session, &[])).await;
    ["x-warpgate-username", "x-warpgate-authentication-type"].map(|name| {
        headers
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
    })
}

#[tokio::test]
async fn the_public_session_sends_no_identity_headers() {
    for username in [PUBLIC_USERNAME, "someone"] {
        let auth = SessionAuthorization::Ticket {
            user_id: NOBODY,
            username: username.into(),
            target_id: TARGET,
            ticket_id: None,
        };
        assert_eq!(identity_headers(auth).await, [None, None], "{username}");
    }
}

/// The nil user id marks the public session, not its name.
#[tokio::test]
async fn a_real_user_named_public_gets_identity_headers() {
    let auth = SessionAuthorization::User {
        user_id: user_id_of("alice"),
        username: PUBLIC_USERNAME.into(),
    };
    assert_eq!(
        identity_headers(auth).await,
        [Some(PUBLIC_USERNAME.into()), Some("user".into())]
    );
}

/// The caller's own identity headers never reach the target, in any spelling,
/// twice or as a list.
#[tokio::test]
async fn an_anonymous_caller_cannot_claim_a_username_upstream() {
    for headers in [
        &[("X-Warpgate-Username", "mallory")][..],
        &[("x-WARPGATE-username", "mallory")],
        &[("X_Warpgate_Username", "mallory")],
        &[
            ("X-Warpgate-Username", "mallory"),
            ("x-warpgate-username", "admin"),
        ],
        &[("X-Warpgate-Username", "mallory, admin")],
    ] {
        let served = served(request_on(Session::default(), headers), None).await;
        assert_public(&served, &format!("{headers:?}"));
    }
}

#[tokio::test]
async fn an_anonymous_caller_cannot_claim_an_authentication_type_upstream() {
    for headers in [
        &[("X-Warpgate-Authentication-Type", "user")][..],
        &[("x-WARPGATE-authentication-TYPE", "user")],
        &[
            ("X-Warpgate-Username", "mallory"),
            ("X-Warpgate-Authentication-Type", "user, ticket"),
        ],
    ] {
        let served = served(request_on(Session::default(), headers), None).await;
        assert_public(&served, &format!("{headers:?}"));
    }
}

/// The claimed name and type are dropped, not sent next to the real ones.
#[tokio::test]
async fn a_logged_in_caller_cannot_claim_another_username_upstream() {
    let req = request_on(
        handed_off("alice", TARGET, HOST),
        &[
            ("X-Warpgate-Username", "bob"),
            ("x-WARPGATE-username", "mallory"),
            ("X-Warpgate-Authentication-Type", "ticket"),
        ],
    );
    let (_, _, sent) = served(req, Some(user("alice"))).await;
    assert_eq!(sent, identity("alice", "user"));
}
