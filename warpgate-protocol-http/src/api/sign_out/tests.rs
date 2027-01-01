//! The sign-out behind the session and scope middlewares production uses, on
//! the control plane and on targets' own hosts.
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};

use poem::http::uri::Scheme;
use poem::http::{Method, StatusCode};
use poem::session::ServerSession;
use poem::test::{TestClient, TestResponse};
use poem::web::Query;
use poem::{Endpoint, EndpointExt, Route, get, handler};
use poem_openapi::OpenApiService;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    Set,
};
use uuid::Uuid;
use warpgate_common::{
    NodeId, Protocol, TargetId, UserId, UserSessionId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_common_http::PlainHttpListener;
use warpgate_core::test_clock::run_on_paused_clock;
use warpgate_core::{SessionHandle, State, UserSessionStateInit, WarpgateServerHandle};
use warpgate_db_entities::HttpSession;
use warpgate_sso::{SsoProviderConfig, WarpgateIdToken};

use super::*;
use crate::api::common::{close_logins, sign_out_scopes};
use crate::common::{
    BoundSessionAuthorization, LoginProvider, SESSION_COOKIE_NAME, session_cookie_config,
};
use crate::middleware::{ManagementScopeMiddleware, OriginCheckMiddleware};
use crate::second_press::keep_cookie_for_second_press;
use crate::session::SESSION_ID_SESSION_KEY;
use crate::session_storage::SharedSessionStorage;
use crate::test_db::{
    browser_session_stored, file_db, hold_write_lock, insert_http_target, insert_open_user_session,
    insert_user, memory_db, services, user_session_open,
};

mod header;

const MAIN: &str = "warp.example.com";
/// A target with the option set.
const TRUSTED: &str = "app.example.com:3000";
/// A target without it.
const PLAIN: &str = "plain.example.com:3000";
const SIGN_OUT: &str = "/@warpgate/api/auth/sign-out";
const FIXED: &str = "https://idp.example.com/logout?rd=https%3A%2F%2Fapp.example.com%2F&x";

const ALICE: UserId = UserId(Uuid::from_u128(1));

/// An unsigned ID token: nothing on the sign-out path verifies it.
fn id_token() -> String {
    let segment = |json: &str| data_encoding::BASE64URL_NOPAD.encode(json.as_bytes());
    format!(
        "{}.{}.{}",
        segment(r#"{"alg":"RS256"}"#),
        segment(
            r#"{"iss":"https://idp.invalid","aud":["warpgate"],"exp":4102444800,"iat":1700000000,"sub":"alice"}"#
        ),
        segment("signature"),
    )
}

#[derive(Deserialize)]
struct Seed {
    user_session: UserSessionId,
    /// A target-host session for this target on this host, else the control
    /// plane's own.
    target: Option<TargetId>,
    hostname: Option<String>,
    /// The SSO provider the login came through.
    provider: Option<String>,
    ticket: Option<bool>,
    /// The provider a handoff recorded in the target-host session.
    bound_provider: Option<String>,
}

#[handler]
fn seed(session: &Session, Query(seed): Query<Seed>) {
    session.set(SESSION_ID_SESSION_KEY, seed.user_session);
    if seed.ticket == Some(true) {
        session.set_auth(SessionAuthorization::Ticket {
            user_id: ALICE,
            username: "alice".into(),
            target_id: seed.target.unwrap(),
            ticket_id: Some(Uuid::from_u128(8)),
        });
    } else if let (Some(target_id), Some(hostname)) = (seed.target, seed.hostname) {
        session.set_bound_auth(BoundSessionAuthorization {
            user_id: ALICE,
            username: "alice".into(),
            target_id,
            hostname,
        });
    } else {
        session.set_auth(SessionAuthorization::User {
            user_id: ALICE,
            username: "alice".into(),
        });
    }
    if let Some(name) = seed.bound_provider {
        session.set_bound_login_provider(LoginProvider {
            name,
            supports_single_logout: true,
        });
    }
    if let Some(provider) = seed.provider {
        session.set_sso_login_state(SsoLoginState {
            token: WarpgateIdToken::from_str(&id_token()).unwrap(),
            provider,
            // Judged by today's settings and metadata, not by this.
            supports_single_logout: false,
            subject: Some("alice".into()),
            sid: None,
        });
    }
}

/// Counts how often a login's connections were closed.
struct Closes(Arc<AtomicUsize>);

impl SessionHandle for Closes {
    fn close(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct World<E> {
    app: Arc<E>,
    db: DatabaseConnection,
    services: Services,
    trusted: TargetId,
    plain: TargetId,
    trusted_name: String,
    plain_name: String,
}

async fn world() -> World<impl Endpoint> {
    world_over(memory_db().await).await
}

async fn world_over(db: DatabaseConnection) -> World<impl Endpoint> {
    insert_user(&db, ALICE, "alice").await;
    let trusted = insert_http_target(
        &db,
        serde_json::json!({"external_host": TRUSTED, "sign_out_return": "/signed-out"}),
    )
    .await;
    let plain = insert_http_target(&db, serde_json::json!({"external_host": PLAIN})).await;
    let services = services(db.clone()).await;
    {
        let mut config = services.config.lock().await;
        config.store.external_host = Some(MAIN.into());
        config.store.http.external_port = Some(443);
    }
    let ctx = UnauthenticatedRequestContext::new(services.clone()).await;
    let session_store = SessionStore::new();
    let app = Route::new()
        .at("/seed", get(seed))
        .nest(
            "/@warpgate",
            Route::new()
                .nest(
                    "/api",
                    OpenApiService::new(
                        (
                            Api,
                            crate::api::auth::Api,
                            crate::api::sso_provider_list::Api,
                        ),
                        "test",
                        "0",
                    ),
                )
                .with(OriginCheckMiddleware)
                .with(ManagementScopeMiddleware),
        )
        .data(session_store.clone())
        .data(ctx)
        .with(ServerSession::new(
            session_cookie_config(),
            SharedSessionStorage::new(db.clone()),
        ));
    let app = keep_cookie_for_second_press(app).data(session_store);
    World {
        app: Arc::new(app),
        db,
        services,
        trusted,
        plain,
        trusted_name: format!("target-{trusted}"),
        plain_name: format!("target-{plain}"),
    }
}

/// One sign-in of alice's: the control plane's browser session, and the one
/// handed off from it to a target's host.
struct Login {
    id: UserSessionId,
    control_plane: String,
    on_target: String,
}

impl<E: Endpoint> World<E> {
    async fn seed(&self, query: String) -> String {
        let resp = TestClient::new(self.app.clone())
            .get(format!("/seed?{query}"))
            .send()
            .await;
        resp.assert_status_is_ok();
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

    async fn sign_in(&self, provider: Option<&str>) -> Login {
        let id = insert_open_user_session(&self.db, ALICE).await;
        let sso = provider.map_or_else(String::new, |name| format!("&provider={name}"));
        Login {
            id,
            control_plane: self.seed(format!("user_session={id}{sso}")).await,
            on_target: self.bound_to(id, self.trusted, TRUSTED).await,
        }
    }

    async fn bound_to(&self, id: UserSessionId, target: TargetId, host: &str) -> String {
        self.seed(format!("user_session={id}&target={target}&hostname={host}"))
            .await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        host: &str,
        origin: Option<&str>,
        cookie: Option<&str>,
        form: &str,
    ) -> TestResponse {
        let request = served_request(method, path, Scheme::HTTPS, host, origin, cookie, form);
        TestResponse(self.app.get_response(request).await)
    }

    async fn post(
        &self,
        host: &str,
        origin: Option<&str>,
        cookie: Option<&str>,
        form: &str,
    ) -> TestResponse {
        self.send(Method::POST, SIGN_OUT, host, origin, cookie, form)
            .await
    }

    /// Posts from a page on `host` itself.
    async fn sign_out(&self, host: &str, cookie: &str, form: &str) -> TestResponse {
        self.post(host, Some(&format!("https://{host}")), Some(cookie), form)
            .await
    }

    async fn configure(&self, provider: SsoProviderConfig) {
        self.services.config.lock().await.store.sso_providers = vec![provider];
    }

    /// Whether the login and both its browser sessions are gone.
    async fn has_ended(&self, login: &Login) -> bool {
        let open = user_session_open(&self.db, login.id).await;
        let control_plane = browser_session_stored(&self.db, &login.control_plane).await;
        let on_target = browser_session_stored(&self.db, &login.on_target).await;
        assert!(
            open == control_plane && open == on_target,
            "ended in part: {open} {control_plane} {on_target}"
        );
        !open
    }

    /// A live connection of the login on this node, and its count of closes.
    async fn connect(&self, login: &Login) -> (Arc<Mutex<WarpgateServerHandle>>, Arc<AtomicUsize>) {
        let closes = Arc::new(AtomicUsize::new(0));
        let handle = State::adopt_user_session(
            &self.services.state,
            login.id,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(Closes(closes.clone())),
            },
        )
        .await;
        (handle, closes)
    }
}

/// A request built as the server builds it (poem's `TestClient` leaves
/// `original_uri` at `/`, and the scope middleware reads that).
fn served_request(
    method: Method,
    path: &str,
    scheme: Scheme,
    host: &str,
    origin: Option<&str>,
    cookie: Option<&str>,
    form: &str,
) -> Request {
    let mut builder = poem::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", host)
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(origin) = origin {
        builder = builder.header("origin", origin);
    }
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    let (parts, ()) = builder.body(()).unwrap().into_parts();
    Request::from_parts(
        poem::RequestParts::from((
            parts,
            poem::web::LocalAddr::default(),
            poem::web::RemoteAddr::default(),
            scheme,
        )),
        poem::Body::from(form.to_owned()),
    )
}

fn provider(issuer: &str, extra: serde_json::Value) -> SsoProviderConfig {
    let mut config = serde_json::json!({
        "name": "idp",
        "provider": {
            "type": "custom",
            "client_id": "client",
            "client_secret": "unused",
            "issuer_url": issuer,
            "scopes": [],
        },
    });
    for (key, value) in extra.as_object().unwrap() {
        config[key] = value.clone();
    }
    serde_json::from_value(config).unwrap()
}

/// A provider that answers discovery, with a sign-out address or without.
async fn stand_in_idp(with_sign_out: bool) -> String {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let mut discovery = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    });
    if with_sign_out {
        discovery["end_session_endpoint"] = format!("{issuer}/end").into();
    }
    let app = Route::new()
        .at(
            "/.well-known/openid-configuration",
            get(poem::endpoint::make_sync(move |_| {
                poem::web::Json(discovery.clone())
            })),
        )
        .at(
            "/jwks",
            get(poem::endpoint::make_sync(|_| {
                poem::web::Json(serde_json::json!({"keys": []}))
            })),
        );
    let acceptor = poem::listener::TcpAcceptor::from_tokio(listener).unwrap();
    tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));
    issuer
}

/// The address a `303` leads to, checked for the headers every one carries.
fn location(resp: &TestResponse) -> String {
    let header = |name: &str| {
        resp.0
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(resp.0.status(), StatusCode::SEE_OTHER);
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(header("referrer-policy"), "no-referrer");
    header("location")
}

#[tokio::test]
async fn only_a_page_on_the_same_origin_may_sign_out() {
    let world = world().await;
    let login = world.sign_in(None).await;
    for (host, cookie) in [(MAIN, &login.control_plane), (TRUSTED, &login.on_target)] {
        for origin in [
            None,
            Some("null"),
            Some(""),
            Some("https://elsewhere.example"),
            Some("https://plain.example.com:3000"),
            // The same host with another scheme or port, and the other of the
            // two hosts.
            Some("http://warp.example.com"),
            Some("http://app.example.com:3000"),
            Some("https://warp.example.com:8443"),
            Some("https://app.example.com"),
            Some(if host == MAIN {
                "https://app.example.com:3000"
            } else {
                "https://warp.example.com"
            }),
            // More than an origin.
            Some("https://warp.example.com/page"),
            Some("https://user@app.example.com:3000"),
            Some("blob:https://warp.example.com/x"),
        ] {
            let resp = world.post(host, origin, Some(cookie), "").await;
            if host == MAIN {
                resp.assert_status(StatusCode::FORBIDDEN);
            } else {
                assert_eq!(
                    location(&resp),
                    "https://app.example.com:3000/signed-out?ended=none"
                );
            }
            assert!(!world.has_ended(&login).await, "{host} {origin:?}");
        }
    }
}

/// A plain-HTTP loopback listener has one origin, the one it is reached at:
/// not the configured address, nor the same name with TLS or another port.
#[tokio::test]
async fn on_a_loopback_listener_only_its_own_origin_may_sign_out() {
    const HOST: &str = "localhost:8888";
    let world = world().await;
    // With port 443, `https://localhost` is an address of the control plane's
    // on any other listener.
    world.services.config.lock().await.store.external_host = Some("localhost".into());
    let login = world.sign_in(None).await;
    let post = async |origin: Option<&str>| {
        let mut request = served_request(
            Method::POST,
            SIGN_OUT,
            Scheme::HTTP,
            HOST,
            origin,
            Some(&login.control_plane),
            "",
        );
        request.extensions_mut().insert(PlainHttpListener(true));
        TestResponse(world.app.get_response(request).await)
    };
    for origin in [
        None,
        Some("null"),
        Some("https://localhost"),
        Some("https://localhost:8888"),
        Some("http://localhost"),
        Some("http://localhost:9999"),
        Some("http://127.0.0.1:8888"),
        Some("https://elsewhere.example"),
    ] {
        post(origin).await.assert_status(StatusCode::FORBIDDEN);
        assert!(!world.has_ended(&login).await, "{origin:?}");
    }
    let resp = post(Some("http://localhost:8888")).await;
    assert_eq!(location(&resp), "http://localhost:8888/");
    assert!(world.has_ended(&login).await);
}

/// Another node is asked to close the login's connections too. One that
/// breaks off does not keep the browser from the provider.
#[tokio::test]
async fn a_node_that_fails_does_not_hold_up_the_sign_out() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let world = world().await;
    world
        .configure(provider(
            "https://idp.invalid",
            serde_json::json!({"sign_out_url": FIXED}),
        ))
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    warpgate_db_entities::Node::ActiveModel {
        id: Set(NodeId(Uuid::new_v4())),
        address: Set(listener.local_addr().unwrap().to_string()),
        hostname: Set("other".into()),
        last_seen: Set(time::OffsetDateTime::now_utc()),
        tls_spki_sha256: Set(Some(
            world.services.cluster.tls_identity.spki_sha256_hex.clone(),
        )),
        encryption_key_fingerprint: Set(None),
    }
    .insert(&world.db)
    .await
    .unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    tokio::spawn({
        let asked = asked.clone();
        async move {
            while listener.accept().await.is_ok() {
                asked.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    for host in [MAIN, TRUSTED] {
        let login = world.sign_in(Some("idp")).await;
        let cookie = if host == MAIN {
            &login.control_plane
        } else {
            &login.on_target
        };
        asked.store(0, Ordering::SeqCst);
        let resp = world.sign_out(host, cookie, "").await;
        assert_eq!(location(&resp), FIXED, "{host}");
        assert!(world.has_ended(&login).await, "{host}");
        assert!(asked.load(Ordering::SeqCst) > 0, "{host}: not asked");
    }
}

#[tokio::test]
async fn an_unknown_scope_is_a_bad_request() {
    let world = world().await;
    let login = world.sign_in(None).await;
    for form in ["scope=everything", "scope=", "scope=ALL"] {
        world
            .sign_out(MAIN, &login.control_plane, form)
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        assert!(!world.has_ended(&login).await, "{form}");
    }
}

#[tokio::test]
async fn a_get_signs_nobody_out() {
    let world = world().await;
    let login = world.sign_in(None).await;
    for (host, cookie, status) in [
        (MAIN, &login.control_plane, StatusCode::METHOD_NOT_ALLOWED),
        (TRUSTED, &login.on_target, StatusCode::NOT_FOUND),
    ] {
        world
            .send(
                Method::GET,
                SIGN_OUT,
                host,
                Some(&format!("https://{host}")),
                Some(cookie),
                "",
            )
            .await
            .assert_status(status);
        assert!(!world.has_ended(&login).await);
    }
}

/// A ticket session is refused wherever it is presented, and stays.
#[tokio::test]
async fn a_ticket_signs_nobody_out() {
    let world = world().await;
    for host in [MAIN, TRUSTED] {
        let id = insert_open_user_session(&world.db, ALICE).await;
        let cookie = world
            .seed(format!(
                "user_session={id}&target={}&ticket=true",
                world.trusted
            ))
            .await;
        world
            .sign_out(host, &cookie, "")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(user_session_open(&world.db, id).await);
        assert!(browser_session_stored(&world.db, &cookie).await);
    }
}

/// A request the authentication layer let in by a token or a ticket is not a
/// browser's, whatever its session says.
#[tokio::test]
async fn a_token_signs_nobody_out() {
    let ctx = UnauthenticatedRequestContext::new(services(memory_db().await).await).await;
    let user = || SessionAuthorization::User {
        user_id: ALICE,
        username: "alice".into(),
    };
    let ticket = SessionAuthorization::Ticket {
        user_id: ALICE,
        username: "alice".into(),
        target_id: TargetId(Uuid::from_u128(7)),
        ticket_id: Some(Uuid::from_u128(8)),
    };
    let session = Session::default();
    session.set_auth(user());
    let mut request = Request::default();
    assert!(is_browser_sign_in(&request, &session));
    for (auth, expected) in [
        (RequestAuthorization::Session(user()), true),
        (RequestAuthorization::Session(ticket), false),
        (
            RequestAuthorization::UserToken {
                user_id: ALICE,
                username: "alice".into(),
            },
            false,
        ),
        (RequestAuthorization::AdminToken, false),
    ] {
        request.set_data(ctx.to_authenticated(auth));
        assert_eq!(is_browser_sign_in(&request, &session), expected);
    }
}

/// From either address the whole login ends, and only it: another login of
/// the same user stays, with its connections.
#[tokio::test]
async fn exactly_this_login_ends_with_its_connections() {
    let world = world().await;
    for host in [MAIN, TRUSTED] {
        let login = world.sign_in(None).await;
        let other = world.sign_in(None).await;
        let (_live, closed) = world.connect(&login).await;
        let (_other_live, other_closed) = world.connect(&other).await;
        let (cookie, page) = if host == MAIN {
            (&login.control_plane, "https://warp.example.com/")
        } else {
            (&login.on_target, "https://app.example.com:3000/signed-out")
        };

        let resp = world.sign_out(host, cookie, "").await;
        assert_eq!(location(&resp), page);
        assert!(world.has_ended(&login).await, "{host}");
        assert!(closed.load(Ordering::SeqCst) > 0, "{host}: left open");
        assert!(!world.has_ended(&other).await, "{host}");
        assert_eq!(other_closed.load(Ordering::SeqCst), 0, "{host}");
    }
}

/// Without the option the route does not exist on the target's own host.
#[tokio::test]
async fn a_target_without_the_option_has_no_sign_out() {
    let world = world().await;
    let login = world.sign_in(None).await;
    let cookie = world.bound_to(login.id, world.plain, PLAIN).await;
    world
        .sign_out(PLAIN, &cookie, "")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    assert!(!world.has_ended(&login).await);
    assert!(browser_session_stored(&world.db, &cookie).await);
}

/// A session that is not this target's counts as not signed in there: the
/// control plane's own cookie, or another target's.
#[tokio::test]
async fn a_session_of_another_host_ends_nothing() {
    let world = world().await;
    let login = world.sign_in(Some("idp")).await;
    let elsewhere = world.bound_to(login.id, world.plain, PLAIN).await;
    for (host, cookie, page) in [
        (
            TRUSTED,
            &login.control_plane,
            "https://app.example.com:3000/signed-out?ended=none",
        ),
        (
            TRUSTED,
            &elsewhere,
            "https://app.example.com:3000/signed-out?ended=none",
        ),
        (
            MAIN,
            &login.on_target,
            "https://warp.example.com/?ended=none",
        ),
    ] {
        let resp = world.sign_out(host, cookie, "").await;
        assert_eq!(location(&resp), page);
        assert!(!world.has_ended(&login).await, "{host}");
    }
}

#[tokio::test]
async fn already_signed_out_leads_to_the_return_page_with_a_marker() {
    let world = world().await;
    for (host, page) in [
        (MAIN, "https://warp.example.com/?ended=none"),
        (
            TRUSTED,
            "https://app.example.com:3000/signed-out?ended=none",
        ),
    ] {
        let origin = format!("https://{host}");
        for form in ["", "scope=all", "scope=gateway"] {
            let resp = world.post(host, Some(&origin), None, form).await;
            assert_eq!(location(&resp), page, "{form}");
        }
    }
}

/// `target` picks the return page on the control plane; a name that does not
/// exist and a target without the option are answered alike.
#[tokio::test]
async fn the_named_targets_return_page_is_used_on_the_control_plane_only() {
    let world = world().await;
    let front = "https://warp.example.com/";
    for (name, page) in [
        (
            world.trusted_name.as_str(),
            "https://warp.example.com/signed-out",
        ),
        (world.plain_name.as_str(), front),
        ("no-such-target", front),
        ("", front),
    ] {
        let login = world.sign_in(None).await;
        let resp = world
            .sign_out(MAIN, &login.control_plane, &format!("target={name}"))
            .await;
        assert_eq!(location(&resp), page, "{name}");
        assert!(world.has_ended(&login).await);
    }
    let login = world.sign_in(None).await;
    let resp = world
        .sign_out(
            TRUSTED,
            &login.on_target,
            &format!("target={}", world.plain_name),
        )
        .await;
    assert_eq!(location(&resp), "https://app.example.com:3000/signed-out");
}

/// The configured address is used exactly as written, from both addresses,
/// also when the provider's metadata names another.
#[tokio::test]
async fn a_configured_address_is_used_byte_for_byte() {
    let world = world().await;
    let issuer = stand_in_idp(true).await;
    world
        .configure(provider(
            &issuer,
            serde_json::json!({"sign_out_url": FIXED}),
        ))
        .await;
    for host in [MAIN, TRUSTED] {
        let login = world.sign_in(Some("idp")).await;
        let cookie = if host == MAIN {
            &login.control_plane
        } else {
            &login.on_target
        };
        let resp = world.sign_out(host, cookie, "scope=all").await;
        assert_eq!(location(&resp), FIXED, "{host}");
        assert!(world.has_ended(&login).await);
    }
}

/// The metadata's address carries the ID token and the return page, and only
/// the `Location` header carries it.
#[tokio::test]
async fn an_address_from_the_metadata_gets_the_token_and_the_return_page() {
    let world = world().await;
    let issuer = stand_in_idp(true).await;
    world
        .configure(provider(&issuer, serde_json::json!({})))
        .await;
    for (host, page) in [
        (MAIN, "https://warp.example.com/"),
        (TRUSTED, "https://app.example.com:3000/signed-out"),
    ] {
        let login = world.sign_in(Some("idp")).await;
        let cookie = if host == MAIN {
            &login.control_plane
        } else {
            &login.on_target
        };
        let resp = world.sign_out(host, cookie, "").await;
        let address = location(&resp);
        assert!(address.starts_with(&format!("{issuer}/end?")), "{address}");
        let address = Url::parse(&address).unwrap();
        let param = |name: &str| {
            address
                .query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        assert_eq!(param("id_token_hint"), Some(id_token()));
        assert_eq!(param("post_logout_redirect_uri").as_deref(), Some(page));
        for (name, value) in resp.0.headers() {
            assert!(
                name == "location" || !value.to_str().unwrap().contains(&id_token()),
                "{name}"
            );
        }
        assert_eq!(resp.0.into_body().into_string().await.unwrap(), "");
        assert!(world.has_ended(&login).await);
    }
}

/// Whatever is wrong with the provider, the login ends and the browser gets
/// its return page, told that the provider's sign-in goes on.
#[tokio::test]
async fn the_login_ends_when_the_provider_cannot_sign_out() {
    let world = world().await;
    let without_address = stand_in_idp(false).await;
    let unreachable = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    for (case, config) in [
        ("gone", None),
        (
            "no address",
            Some(provider(&without_address, serde_json::json!({}))),
        ),
        (
            "unreachable",
            Some(provider(&unreachable, serde_json::json!({}))),
        ),
    ] {
        world.services.config.lock().await.store.sso_providers = config.into_iter().collect();
        for (host, page) in [
            (MAIN, "https://warp.example.com/?provider=kept"),
            (
                TRUSTED,
                "https://app.example.com:3000/signed-out?provider=kept",
            ),
        ] {
            let login = world.sign_in(Some("idp")).await;
            let cookie = if host == MAIN {
                &login.control_plane
            } else {
                &login.on_target
            };
            let resp = world.sign_out(host, cookie, "").await;
            assert_eq!(location(&resp), page, "{case}");
            assert!(world.has_ended(&login).await, "{case} {host}");
        }
    }
}

/// `scope=gateway` leaves the provider alone and says so, unless its
/// `disable_local_logout` applies: then nothing ends.
#[tokio::test]
async fn the_gateway_scope_keeps_the_provider_or_is_refused() {
    let world = world().await;
    for (disabled, host) in [
        (false, MAIN),
        (false, TRUSTED),
        (true, MAIN),
        (true, TRUSTED),
    ] {
        world
            .configure(provider(
                "https://idp.invalid",
                serde_json::json!({"sign_out_url": FIXED, "disable_local_logout": disabled}),
            ))
            .await;
        let login = world.sign_in(Some("idp")).await;
        let (cookie, page) = if host == MAIN {
            (
                &login.control_plane,
                "https://warp.example.com/?provider=kept",
            )
        } else {
            (
                &login.on_target,
                "https://app.example.com:3000/signed-out?provider=kept",
            )
        };
        let resp = world.sign_out(host, cookie, "scope=gateway").await;
        if !disabled {
            assert_eq!(location(&resp), page);
        } else if host == MAIN {
            resp.assert_status(StatusCode::FORBIDDEN);
        } else {
            // The target's page, which sees that the user is still signed in.
            assert_eq!(
                location(&resp),
                "https://app.example.com:3000/signed-out?ended=none"
            );
        }
        assert_eq!(world.has_ended(&login).await, !disabled, "{host}");
    }
}

/// A login that could not be ended is not reported as signed out, and the
/// browser is not sent on to the provider: an error on the control plane, the
/// return page with the marker for it on a target's own host.
#[tokio::test]
async fn a_login_that_could_not_be_ended_does_not_lead_to_the_provider() {
    let (db, _temp) = file_db(Duration::from_millis(100)).await;
    let world = world_over(db).await;
    world
        .configure(provider(
            "https://idp.invalid",
            serde_json::json!({"sign_out_url": FIXED}),
        ))
        .await;
    for host in [MAIN, TRUSTED] {
        let login = world.sign_in(Some("idp")).await;
        let writer = hold_write_lock(&world.db, Duration::from_secs(3)).await;
        let cookie = if host == MAIN {
            &login.control_plane
        } else {
            &login.on_target
        };
        let resp = world.sign_out(host, cookie, "").await;
        writer.await.unwrap();
        if host == MAIN {
            assert_eq!(resp.0.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert!(resp.0.headers().get("location").is_none());
        } else {
            assert_eq!(
                location(&resp),
                "https://app.example.com:3000/signed-out?ended=none"
            );
        }
        assert!(!world.has_ended(&login).await, "{host}");
    }
}

/// Ending the login fails at first and the close that follows ends it, while a
/// live connection of it is busy. The login has ended, so that is what the
/// sign-out is told; the connection is closed once it is free.
#[tokio::test]
async fn a_busy_connection_does_not_make_an_ended_login_look_open() {
    let world = world().await;
    let login = world.sign_in(None).await;
    let (handle, closes) = world.connect(&login).await;
    let state = handle.lock().await.user_session_state().clone();
    let busy = state.lock().await;
    world
        .db
        .execute_unprepared(
            "CREATE TRIGGER fail_end BEFORE UPDATE ON user_sessions \
             BEGIN SELECT RAISE(ABORT, 'not now'); END",
        )
        .await
        .unwrap();

    let store = SessionStore::new();
    let mut held = store.clone().lock_owned().await;
    let mut ending = Box::pin({
        let (store, services) = (store.clone(), world.services.clone());
        async move {
            let session = Session::default();
            session.set(SESSION_ID_SESSION_KEY, login.id);
            end_login_everywhere(&session, None, &store, &services).await
        }
    });
    // The first attempt is over once the call waits for the store. The lock is
    // fair, so with a waiter it cannot be taken again.
    loop {
        let step = tokio::time::timeout(Duration::from_millis(10), &mut ending).await;
        assert!(step.is_err(), "it did not wait for the store");
        drop(held);
        match store.clone().try_lock_owned() {
            Ok(again) => held = again,
            Err(_) => break,
        }
    }
    assert!(user_session_open(&world.db, login.id).await);
    world
        .db
        .execute_unprepared("DROP TRIGGER fail_end")
        .await
        .unwrap();

    let result = run_on_paused_clock(&world.db, ending).await;
    assert!(!user_session_open(&world.db, login.id).await);
    assert_eq!(closes.load(Ordering::SeqCst), 0);
    result.expect("the login has ended");

    drop(busy);
    State::close_local_sessions_ended_in_db(&world.services.state)
        .await
        .unwrap();
    assert_eq!(closes.load(Ordering::SeqCst), 1);
}

/// A provider's back-channel logout ends several logins at once. One busy
/// connection is no error for it: all of them have ended, the others are
/// closed at once, and the busy one once it is free.
#[tokio::test]
async fn logins_end_although_a_connection_of_one_is_busy() {
    let world = world().await;
    let stuck = world.sign_in(None).await;
    let other = world.sign_in(None).await;
    let (handle, stuck_closes) = world.connect(&stuck).await;
    let (_other_handle, other_closes) = world.connect(&other).await;
    let state = handle.lock().await.user_session_state().clone();
    let busy = state.lock().await;

    let (services, ids) = (world.services.clone(), vec![stuck.id, other.id]);
    let result =
        run_on_paused_clock(&world.db, async move { close_logins(&services, ids).await }).await;
    result.expect("the logins have ended");
    assert!(!user_session_open(&world.db, stuck.id).await);
    assert!(!user_session_open(&world.db, other.id).await);
    assert_eq!(stuck_closes.load(Ordering::SeqCst), 0);
    assert_eq!(other_closes.load(Ordering::SeqCst), 1);

    drop(busy);
    State::close_local_sessions_ended_in_db(&world.services.state)
        .await
        .unwrap();
    assert_eq!(stuck_closes.load(Ordering::SeqCst), 1);
}

/// What a target is told of the scopes a session may use.
#[test]
fn the_scopes_follow_the_login_and_the_settings() {
    let scopes = |supported: Option<bool>, settings: Option<serde_json::Value>| {
        let login = supported.map(|supports_single_logout| LoginProvider {
            name: "idp".into(),
            supports_single_logout,
        });
        let mut config = WarpgateConfig {
            store: WarpgateConfigStore::default(),
        };
        config.store.sso_providers = settings
            .map(|extra| provider("https://idp.invalid", extra))
            .into_iter()
            .collect();
        sign_out_scopes(login.as_ref(), &config)
    };
    let plain = || Some(serde_json::json!({}));
    let fixed = || Some(serde_json::json!({"sign_out_url": FIXED}));
    let disabled = || Some(serde_json::json!({"disable_local_logout": true}));

    assert_eq!(scopes(None, fixed()), "gateway");
    assert_eq!(scopes(Some(false), plain()), "gateway");
    assert_eq!(scopes(Some(true), plain()), "all, gateway");
    assert_eq!(scopes(Some(false), fixed()), "all, gateway");
    assert_eq!(scopes(Some(true), disabled()), "all");
    // The flag only applies where the provider's sign-in can be ended.
    assert_eq!(scopes(Some(false), disabled()), "gateway");
    // The provider is no longer configured.
    assert_eq!(scopes(Some(true), None), "gateway");
}

/// The two older calls on the control plane close the login's connections too.
/// `/sso/logout` says so when the provider has no sign-out address.
#[tokio::test]
async fn the_older_calls_close_the_logins_connections() {
    let world = world().await;
    let issuer = stand_in_idp(false).await;
    world
        .configure(provider(&issuer, serde_json::json!({})))
        .await;
    for (path, status) in [
        ("/@warpgate/api/auth/logout", StatusCode::CREATED),
        ("/@warpgate/api/sso/logout", StatusCode::NO_CONTENT),
    ] {
        let login = world.sign_in(Some("idp")).await;
        let other = world.sign_in(Some("idp")).await;
        let (_live, closed) = world.connect(&login).await;
        let (_other_live, other_closed) = world.connect(&other).await;
        world
            .send(
                Method::POST,
                path,
                MAIN,
                None,
                Some(&login.control_plane),
                "",
            )
            .await
            .assert_status(status);
        assert!(world.has_ended(&login).await, "{path}");
        assert!(closed.load(Ordering::SeqCst) > 0, "{path}: left open");
        assert!(!world.has_ended(&other).await, "{path}");
        assert_eq!(other_closed.load(Ordering::SeqCst), 0, "{path}");
    }
}

/// The control plane's stored session can expire before the one on the target's
/// host. The provider's settings still apply then, by its name; without the ID
/// token there is no address from the metadata.
#[tokio::test]
async fn the_settings_apply_when_the_control_planes_session_is_gone() {
    const KEPT: &str = "https://app.example.com:3000/signed-out?provider=kept";
    const NOTHING: &str = "https://app.example.com:3000/signed-out?ended=none";
    let world = world().await;
    let issuer = stand_in_idp(true).await;
    for (extra, form, expected, ends) in [
        (serde_json::json!({"sign_out_url": FIXED}), "", FIXED, true),
        (
            serde_json::json!({"sign_out_url": FIXED, "disable_local_logout": true}),
            "scope=gateway",
            NOTHING,
            false,
        ),
        (serde_json::json!({}), "", KEPT, true),
    ] {
        world.configure(provider(&issuer, extra)).await;
        let login = world.sign_in(Some("idp")).await;
        let gone = HttpSession::Entity::delete_many()
            .filter(HttpSession::Column::UserSessionId.eq(login.id))
            .filter(HttpSession::Column::Data.contains("auth_sso_login_state"))
            .exec(&world.db)
            .await
            .unwrap();
        assert_eq!(gone.rows_affected, 1);
        let cookie = world
            .seed(format!(
                "user_session={}&target={}&hostname={TRUSTED}&bound_provider=idp",
                login.id, world.trusted
            ))
            .await;
        let resp = world.sign_out(TRUSTED, &cookie, form).await;
        assert_eq!(location(&resp), expected, "{form}");
        // The control plane's session went before, so only these two are left to end.
        let open = user_session_open(&world.db, login.id).await;
        let on_target = browser_session_stored(&world.db, &login.on_target).await;
        assert_eq!((open, on_target), (!ends, !ends), "{form}");
    }
}

/// The session cookie a response sets: its value and how long it is kept.
fn session_cookie(resp: &TestResponse) -> Option<(String, Option<i64>)> {
    resp.0
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| cookie::Cookie::parse(value.to_str().ok()?).ok())
        .find(|cookie| cookie.name() == SESSION_COOKIE_NAME)
        .map(|cookie| {
            (
                format!("{}={}", cookie.name(), cookie.value()),
                cookie.max_age().map(|age| age.whole_seconds()),
            )
        })
}

/// A double click: the browser follows the second answer only, so that one
/// leads to the provider too. It carries no ID token, which is gone.
#[tokio::test]
async fn a_second_press_leads_to_the_provider_again() {
    let world = world().await;
    let issuer = stand_in_idp(true).await;
    for (settings, fixed) in [
        (serde_json::json!({"sign_out_url": FIXED}), true),
        (serde_json::json!({}), false),
    ] {
        world.configure(provider(&issuer, settings)).await;
        for (host, page) in [
            (MAIN, "https://warp.example.com/"),
            (TRUSTED, "https://app.example.com:3000/signed-out"),
        ] {
            let login = world.sign_in(Some("idp")).await;
            let cookie = if host == MAIN {
                &login.control_plane
            } else {
                &login.on_target
            };
            let first = world.sign_out(host, cookie, "").await;
            assert!(world.has_ended(&login).await);
            assert_eq!(session_cookie(&first), Some((cookie.clone(), Some(30))));

            let second = location(&world.sign_out(host, cookie, "").await);
            if fixed {
                assert_eq!(second, FIXED, "{host}");
            } else {
                let second = Url::parse(&second).unwrap();
                assert!(second.as_str().starts_with(&format!("{issuer}/end?")));
                let params: std::collections::HashMap<_, _> =
                    second.query_pairs().into_owned().collect();
                assert_eq!(params["post_logout_redirect_uri"], page);
                assert_eq!(params["client_id"], "client");
                assert!(!params.contains_key("id_token_hint"));
            }
            // The kept cookie opens nothing.
            let info = world
                .send(
                    Method::POST,
                    "/@warpgate/api/sso/logout",
                    MAIN,
                    Some(&format!("https://{MAIN}")),
                    Some(cookie),
                    "",
                )
                .await;
            assert_ne!(info.0.status(), StatusCode::OK);
        }
    }
}

/// Only the browser that signed out, from its own page, and only where the
/// first press led to the provider.
#[tokio::test]
async fn a_second_press_is_led_on_for_the_same_cookie_only() {
    let world = world().await;
    let issuer = stand_in_idp(true).await;
    world
        .configure(provider(
            &issuer,
            serde_json::json!({"sign_out_url": FIXED}),
        ))
        .await;
    let origin = format!("https://{MAIN}");
    let nothing = "https://warp.example.com/?ended=none";

    let login = world.sign_in(Some("idp")).await;
    world.sign_out(MAIN, &login.control_plane, "").await;
    let other = format!("{SESSION_COOKIE_NAME}=another-value");
    for cookie in [None, Some(other.as_str())] {
        let resp = world.post(MAIN, Some(&origin), cookie, "").await;
        assert_eq!(location(&resp), nothing);
    }
    let foreign = world
        .post(
            MAIN,
            Some("https://evil.example.org"),
            Some(&login.control_plane),
            "",
        )
        .await;
    assert_eq!(foreign.0.status(), StatusCode::FORBIDDEN);
    let resp = world
        .sign_out(MAIN, &login.control_plane, "scope=gateway")
        .await;
    assert_eq!(location(&resp), nothing);

    // Nothing is held, and the cookie goes at once, when the first press left
    // the provider's sign-in alone or there was none.
    for (provider, form) in [(Some("idp"), "scope=gateway"), (None, "")] {
        let login = world.sign_in(provider).await;
        let first = world.sign_out(MAIN, &login.control_plane, form).await;
        let (_, kept_for) = session_cookie(&first).expect("the cookie's removal");
        assert_eq!(kept_for, Some(0), "{form}");
        let resp = world.sign_out(MAIN, &login.control_plane, "").await;
        assert_eq!(location(&resp), nothing, "{form}");
    }
}

/// The provider went away between the two presses.
#[tokio::test]
async fn a_second_press_says_when_the_provider_cannot_be_asked() {
    let world = world().await;
    let issuer = stand_in_idp(true).await;
    world
        .configure(provider(&issuer, serde_json::json!({})))
        .await;
    let login = world.sign_in(Some("idp")).await;
    world.sign_out(MAIN, &login.control_plane, "").await;
    world.services.config.lock().await.store.sso_providers = vec![];
    let resp = world.sign_out(MAIN, &login.control_plane, "").await;
    assert_eq!(location(&resp), "https://warp.example.com/?provider=kept");
}
