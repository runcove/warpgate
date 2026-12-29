//! What a target is told of the sign-out (`x-warpgate-sign-out`), read off the
//! requests that reach it: a browser's request goes over a socket through the
//! sign-in gate and the catchall, wrapped as `lib.rs` wraps them.
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use warpgate_common::RoleId;
use warpgate_db_entities::Ticket::{self, TicketOrigin};
use warpgate_db_entities::{Role, Target, TargetRoleAssignment, UserRoleAssignment};

use super::*;
use crate::catchall::catchall_endpoint;
use crate::client_cache::HttpClientCache;
use crate::common::{inject_request_authorization, page_auth};

/// A public target with the option set.
const PUBLIC: &str = "open.example.com:3000";

/// The header as a browser would send it, twice and in odd letter case.
const FORGED: &str = "X-WarpGate-SIGN-Out: all\r\nx-warpgate-sign-out: all, gateway\r\n";

#[derive(Clone, Copy, Debug)]
enum Kind {
    Page,
    WebSocket,
}

const KINDS: [Kind; 2] = [Kind::Page, Kind::WebSocket];

struct Gateway<E> {
    world: World<E>,
    address: String,
    /// The head of each request that reached the target.
    seen: mpsc::UnboundedReceiver<String>,
    public: TargetId,
    /// A target with the option set and no host of its own, so it is served on
    /// the control plane's.
    unbound: TargetId,
}

/// Every target here leads to the one stand-in upstream and has `configured`
/// as its extra headers. Alice has a role for each.
async fn gateway(configured: serde_json::Value) -> Gateway<impl Endpoint> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let world = world().await;
    let (url, seen) = upstream().await;
    let public = insert_http_target(&world.db, serde_json::json!({})).await;
    let unbound = insert_http_target(&world.db, serde_json::json!({})).await;
    for (id, mut options) in [
        (
            world.trusted,
            serde_json::json!({"external_host": TRUSTED, "sign_out_return": "/signed-out"}),
        ),
        (world.plain, serde_json::json!({"external_host": PLAIN})),
        (
            public,
            serde_json::json!({
                "external_host": PUBLIC,
                "sign_out_return": "/signed-out",
                "public": true,
            }),
        ),
        (
            unbound,
            serde_json::json!({"sign_out_return": "/signed-out"}),
        ),
    ] {
        options["url"] = url.clone().into();
        options["headers"] = configured.clone();
        let mut row: Target::ActiveModel = Target::Entity::find_by_id(id)
            .one(&world.db)
            .await
            .unwrap()
            .unwrap()
            .into();
        row.options = Set(serde_json::json!({ "http": options }));
        row.update(&world.db).await.unwrap();
    }
    grant(&world.db, &[world.trusted, world.plain, unbound]).await;
    world
        .services
        .config
        .lock()
        .await
        .store
        .http
        .serve_unbound_http_targets = true;

    let storage = SharedSessionStorage::new(world.db.clone());
    let app = Route::new()
        .nest_no_strip("/", page_auth(catchall_endpoint))
        .around(inject_request_authorization)
        .data(SessionStore::new())
        .data(HttpClientCache::new(Duration::MAX))
        .data(UnauthenticatedRequestContext::new(world.services.clone()).await)
        .data(storage.clone())
        .with(ServerSession::new(session_cookie_config(), storage));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let acceptor = poem::listener::TcpAcceptor::from_tokio(listener).unwrap();
    tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));
    Gateway {
        world,
        address,
        seen,
        public,
        unbound,
    }
}

async fn grant(db: &DatabaseConnection, targets: &[TargetId]) {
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
    for target_id in targets {
        TargetRoleAssignment::ActiveModel {
            target_id: Set(*target_id),
            role_id: Set(role_id),
        }
        .insert(db)
        .await
        .unwrap();
    }
    UserRoleAssignment::Entity::idempotent_grant(db, ALICE, role_id, None)
        .await
        .unwrap();
}

/// Reads up to the empty line that ends a request's or a response's head.
async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => break,
        }
    }
    String::from_utf8(head).unwrap()
}

/// The values of the header `name`, one for each time it is there.
fn values(head: &str, name: &str) -> Vec<String> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(found, _)| found.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}

/// A target that answers pages and accepts WebSockets, and hands on the head
/// of each request before it answers.
async fn upstream() -> (String, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                let answer = values(&head, "sec-websocket-key").first().map_or_else(
                    || {
                        "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_owned()
                    },
                    |key| {
                        format!(
                            "HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\n\
                             upgrade: websocket\r\nsec-websocket-accept: {}\r\n\r\n",
                            derive_accept_key(key.as_bytes())
                        )
                    },
                );
                let _ = tx.send(head);
                let _ = stream.write_all(answer.as_bytes()).await;
                // Until the gateway hangs up.
                let _ = stream.read(&mut [0; 64]).await;
            });
        }
    });
    (url, seen)
}

impl<E: Endpoint> Gateway<E> {
    /// Sends a browser's request, with `extra` header lines, and gives the
    /// values of the header the target got with it. Fails if the request did
    /// not reach the target.
    async fn told(
        &mut self,
        kind: Kind,
        host: &str,
        path: &str,
        cookie: Option<&str>,
        extra: &str,
    ) -> Vec<String> {
        let (upgrade, status) = match kind {
            Kind::Page => ("connection: close\r\n", "HTTP/1.1 200"),
            Kind::WebSocket => (
                "connection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\n\
                 sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "HTTP/1.1 101",
            ),
        };
        let cookie = cookie.map_or_else(String::new, |cookie| format!("cookie: {cookie}\r\n"));
        let mut stream = TcpStream::connect(&self.address).await.unwrap();
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nhost: {host}\r\n{upgrade}{cookie}{extra}\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let answer = read_head(&mut stream).await;
        assert!(answer.starts_with(status), "{kind:?} {host}: {answer}");
        let head = self.seen.try_recv().expect("the target got the request");
        values(&head, "x-warpgate-sign-out")
    }

    /// The path that selects the target without a host on the control plane.
    fn unbound_path(&self) -> String {
        format!("/page?warpgate-target=target-{}", self.unbound)
    }

    /// The login's session on `host`, handed off to `target` with the record
    /// of its provider.
    async fn handed_off(&self, login: &Login, target: TargetId, host: &str) -> String {
        self.world
            .seed(format!(
                "user_session={}&target={target}&hostname={host}&bound_provider=idp",
                login.id
            ))
            .await
    }
}

/// On the control plane's host and on a target's own, for a page and for a
/// WebSocket, a target with the option is told the scopes of this login.
#[tokio::test]
async fn a_target_is_told_the_scopes_of_the_login() {
    let mut gateway = gateway(serde_json::json!({})).await;
    let path = gateway.unbound_path();
    for (disabled, sso_scopes) in [(false, "all, gateway"), (true, "all")] {
        gateway
            .world
            .configure(provider(
                "https://idp.invalid",
                serde_json::json!({"sign_out_url": FIXED, "disable_local_logout": disabled}),
            ))
            .await;
        let by_password = gateway.world.sign_in(None).await;
        let by_sso = gateway.world.sign_in(Some("idp")).await;
        let on_target = gateway
            .handed_off(&by_sso, gateway.world.trusted, TRUSTED)
            .await;
        for (host, path, cookie, expected) in [
            (MAIN, path.as_str(), &by_password.control_plane, "gateway"),
            (MAIN, path.as_str(), &by_sso.control_plane, sso_scopes),
            (TRUSTED, "/page", &by_password.on_target, "gateway"),
            (TRUSTED, "/page", &on_target, sso_scopes),
        ] {
            for kind in KINDS {
                assert_eq!(
                    gateway.told(kind, host, path, Some(cookie), "").await,
                    [expected],
                    "{kind:?} {host} {disabled}"
                );
            }
        }
    }
}

/// A target-host session from before the provider was recorded there says
/// `gateway`, although its login came through a provider with a sign-out.
#[tokio::test]
async fn a_session_without_the_record_of_its_provider_gets_gateway() {
    let mut gateway = gateway(serde_json::json!({})).await;
    gateway
        .world
        .configure(provider(
            "https://idp.invalid",
            serde_json::json!({"sign_out_url": FIXED}),
        ))
        .await;
    let login = gateway.world.sign_in(Some("idp")).await;
    for kind in KINDS {
        assert_eq!(
            gateway
                .told(kind, TRUSTED, "/page", Some(&login.on_target), "")
                .await,
            ["gateway"],
            "{kind:?}"
        );
    }
}

/// The browser's own copies never reach a target, whether the gateway sends
/// the header or not.
#[tokio::test]
async fn a_copy_sent_by_the_browser_is_dropped() {
    let mut gateway = gateway(serde_json::json!({})).await;
    let login = gateway.world.sign_in(None).await;
    let on_plain = gateway
        .world
        .bound_to(login.id, gateway.world.plain, PLAIN)
        .await;
    for kind in KINDS {
        assert_eq!(
            gateway
                .told(kind, TRUSTED, "/page", Some(&login.on_target), FORGED)
                .await,
            ["gateway"],
            "{kind:?}"
        );
        for (host, cookie) in [(PLAIN, Some(on_plain.as_str())), (PUBLIC, None)] {
            assert!(
                gateway
                    .told(kind, host, "/page", cookie, FORGED)
                    .await
                    .is_empty(),
                "{kind:?} {host}"
            );
        }
    }
}

/// Nor does a copy among the target's own configured headers.
#[tokio::test]
async fn a_configured_copy_is_dropped() {
    let mut gateway = gateway(serde_json::json!({"X-Warpgate-Sign-Out": "all, gateway"})).await;
    let login = gateway.world.sign_in(None).await;
    let on_plain = gateway
        .world
        .bound_to(login.id, gateway.world.plain, PLAIN)
        .await;
    for kind in KINDS {
        assert_eq!(
            gateway
                .told(kind, TRUSTED, "/page", Some(&login.on_target), "")
                .await,
            ["gateway"],
            "{kind:?}"
        );
        for (host, cookie) in [(PLAIN, Some(on_plain.as_str())), (PUBLIC, None)] {
            assert!(
                gateway
                    .told(kind, host, "/page", cookie, "")
                    .await
                    .is_empty(),
                "{kind:?} {host}"
            );
        }
    }
}

/// A target without the option is told nothing about a signed-in user.
#[tokio::test]
async fn a_target_without_the_option_is_told_nothing() {
    let mut gateway = gateway(serde_json::json!({})).await;
    let login = gateway.world.sign_in(None).await;
    let cookie = gateway.handed_off(&login, gateway.world.plain, PLAIN).await;
    for kind in KINDS {
        assert!(
            gateway
                .told(kind, PLAIN, "/page", Some(&cookie), "")
                .await
                .is_empty(),
            "{kind:?}"
        );
    }
}

/// A ticket's session signs nobody out, so its requests say nothing of it: on
/// a target's own host and on the control plane's.
#[tokio::test]
async fn nothing_is_told_for_a_ticket() {
    for on_own_host in [true, false] {
        let mut gateway = gateway(serde_json::json!({})).await;
        let (target, host, path) = if on_own_host {
            (gateway.world.trusted, TRUSTED, "/page".to_owned())
        } else {
            (gateway.unbound, MAIN, gateway.unbound_path())
        };
        Ticket::ActiveModel {
            // The one `seed` puts into a ticket's session.
            id: Set(Uuid::from_u128(8)),
            secret_hash: Set("hash".into()),
            user_id: Set(ALICE),
            description: Set(String::new()),
            target_id: Set(target),
            uses_left: Set(None),
            origin: Set(TicketOrigin::AdminIssued),
            expiry: Set(None),
            created: Set(time::OffsetDateTime::now_utc()),
        }
        .insert(&gateway.world.db)
        .await
        .unwrap();
        let id = insert_open_user_session(&gateway.world.db, ALICE).await;
        let cookie = gateway
            .world
            .seed(format!("user_session={id}&target={target}&ticket=true"))
            .await;
        for kind in KINDS {
            assert!(
                gateway
                    .told(kind, host, &path, Some(&cookie), "")
                    .await
                    .is_empty(),
                "{kind:?} {host}"
            );
        }
    }
}

/// On a public target only a visitor signed in there is one who can sign out:
/// not one without a session, nor one whose sign-in is the control plane's.
#[tokio::test]
async fn nothing_is_told_for_an_anonymous_visitor_of_a_public_target() {
    let mut gateway = gateway(serde_json::json!({})).await;
    let login = gateway.world.sign_in(None).await;
    let signed_in = gateway
        .world
        .bound_to(login.id, gateway.public, PUBLIC)
        .await;
    for kind in KINDS {
        for cookie in [None, Some(login.control_plane.as_str())] {
            assert!(
                gateway
                    .told(kind, PUBLIC, "/page", cookie, "")
                    .await
                    .is_empty(),
                "{kind:?} {cookie:?}"
            );
        }
        assert_eq!(
            gateway
                .told(kind, PUBLIC, "/page", Some(&signed_in), "")
                .await,
            ["gateway"],
            "{kind:?}"
        );
    }
}
