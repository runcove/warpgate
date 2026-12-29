//! A private app and an app's name nothing is bound to, asked the same things
//! of a whole gateway: every answer must be the same, status, headers and
//! body. See [`crate::app_names`].

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::{Arc, Mutex};

use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, IntoActiveModel, ModelTrait};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::helpers::hash::{generate_ticket_secret, hash_password, hash_secret};
use warpgate_common::{RoleId, TargetId, UserId, UserSessionId};
use warpgate_core::{ProtocolServer, Services};
use warpgate_db_entities::{
    ApiToken, HttpHandoff, Parameters, PasswordCredential, Role, Target, TargetRoleAssignment,
    Ticket, UserRoleAssignment,
};
use warpgate_tls::{TlsCertificateAndPrivateKey, TlsCertificateBundle, TlsPrivateKey};

use crate::HTTPProtocolServer;
use crate::common::HOST_SESSION_COOKIE_NAME;
use crate::handoff::{MAX_STORED, MAX_STORED_PER_HOST, OpenedFor};
use crate::test_db::{insert_user, memory_db, services};

const BASE: &str = "warp.test";
const APPS: &str = "apps.warp.test";
/// The labels compared. One length, so that `Content-Length` can be compared.
const PRIVATE: &str = "aaaa";
const UNKNOWN: &str = "bbbb";
/// An app the visitor may open.
const SHARED: &str = "cccc";
const PUBLIC: &str = "dddd";
/// See [`insert_other_private_apps`].
const REFUSED: &str = "eeee";
const APPROVED: &str = "ffff";
const LIMITED: &str = "gggg";

const NAVIGATION: [(&str, &str); 3] = [
    ("accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-dest", "document"),
];
const CLIENT: [(&str, &str); 1] = [("accept", "*/*")];
const UPGRADE: [(&str, &str); 5] = [
    ("accept", "*/*"),
    ("connection", "upgrade"),
    ("upgrade", "websocket"),
    ("sec-websocket-version", "13"),
    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
];

/// A name as a `Host` header gives it, from its label and the gateway's port.
type Spelling = fn(&str, u16) -> String;

/// Other ways to write a name, each compared for [`SPELLED_PATHS`]. The lookup
/// of a target takes the name in any letter case and the port exactly, so
/// written like this, capitals aside, a private app's name is one no target is
/// bound to. The two must stay alike either way.
const SPELLINGS: [(&str, Spelling); 5] = [
    ("another port", |label, _| format!("{label}.{APPS}:9999")),
    ("port 443", |label, _| format!("{label}.{APPS}:443")),
    ("no port", |label, _| format!("{label}.{APPS}")),
    ("capitals", |label, port| {
        format!("{label}.{APPS}:{port}").to_uppercase()
    }),
    ("a dot at the end", |label, port| {
        format!("{label}.{APPS}.:{port}")
    }),
];

const SPELLED_PATHS: [&str; 6] = [
    "/page?token=secret",
    "/@warpgate/assets/index.js",
    "/@warpgate/api/health",
    "/@warpgate/api/auth/logout",
    "/@warpgate/handoff?warpgate-handoff=x",
    "/@warpgate/handoff/begin?next=/page",
];

struct Gateway {
    port: u16,
    db: DatabaseConnection,
    services: Services,
    client: reqwest::Client,
    visitor: UserId,
    shared: Target::Model,
    /// The visitor's cookie on the sign-in host.
    cookie: String,
    api_token: String,
    next_address: std::sync::atomic::AtomicU16,
}

/// One answer, as it is compared: the status, every header and the body.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn location(&self) -> &str {
        self.header("location").expect("a redirect")
    }

    /// Without what must differ: the name itself, and the secrets made anew
    /// for each request.
    fn comparable(&self, label: &str) -> Self {
        let name = format!("{label}.{APPS}");
        let same_name = |text: &str| {
            text.replace(&name, "<name>")
                .replace(&name.to_uppercase(), "<NAME>")
        };
        let mut headers: Vec<_> = self
            .headers
            .iter()
            .filter(|(key, _)| key != "date")
            .map(|(key, value)| {
                let value = if key == "location" || key == "set-cookie" {
                    without_secrets(value)
                } else {
                    value.clone()
                };
                (key.clone(), same_name(&value))
            })
            .collect();
        headers.sort();
        Self {
            status: self.status,
            headers,
            body: same_name(&self.body),
        }
    }
}

/// `text` with every run of 30 or more letters and digits replaced.
fn without_secrets(text: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in text.chars().map(Some).chain([None]) {
        match c {
            Some(c) if c.is_ascii_alphanumeric() => run.push(c),
            other => {
                out.push_str(if run.len() >= 30 { "<secret>" } else { &run });
                run.clear();
                out.extend(other);
            }
        }
    }
    out
}

async fn insert_app(
    db: &DatabaseConnection,
    label: &str,
    port: u16,
    public: bool,
) -> Target::Model {
    let options = serde_json::json!({
        "url": "http://127.0.0.1:9",
        "external_host": format!("{label}.{APPS}:{port}"),
        "public": public,
    });
    insert_target(db, &format!("target-{label}"), options, false).await
}

async fn insert_target(
    db: &DatabaseConnection,
    name: &str,
    options: serde_json::Value,
    require_approval: bool,
) -> Target::Model {
    Target::ActiveModel {
        id: Set(TargetId(Uuid::new_v4())),
        name: Set(name.to_owned()),
        description: Set(String::new()),
        kind: Set(Target::TargetKind::Http),
        options: Set(serde_json::json!({"http": options})),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        ticket_max_uses: Set(None),
        require_approval: Set(require_approval),
        provider: Set(None),
        creator_user_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap()
}

/// The other private apps: one whose hostname a second target shares, so
/// that its binding is refused, one that would be public but asks for an
/// approval, and one with every option that answers requests by itself.
async fn insert_other_private_apps(db: &DatabaseConnection, port: u16) {
    for (name, port) in [("first", port), ("second", port.wrapping_add(1))] {
        let options = serde_json::json!({
            "url": "http://127.0.0.1:9",
            "external_host": format!("{REFUSED}.{APPS}:{port}"),
        });
        insert_target(db, name, options, false).await;
    }
    let options = serde_json::json!({
        "url": "http://127.0.0.1:9",
        "external_host": format!("{APPROVED}.{APPS}:{port}"),
        "public": true,
    });
    insert_target(db, "approved", options, true).await;
    let options = serde_json::json!({
        "url": "http://127.0.0.1:9",
        "external_host": format!("{LIMITED}.{APPS}:{port}"),
        "path_allowlist": ["/client.js"],
        "websocket_paths": ["/ws"],
        "single_websocket": true,
        "sign_out_return": "/signed-out",
    });
    insert_target(db, "limited", options, false).await;
}

/// How the gateway under test differs from the usual one.
#[derive(Clone, Copy, Default)]
struct Setup {
    without_app_domain: bool,
    sso_redirect: bool,
    /// `http.unauthenticated_message` is set.
    message: bool,
}

async fn gateway(setup: Setup) -> Gateway {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = memory_db().await;
    let visitor = UserId(Uuid::new_v4());
    insert_user(&db, visitor, "visitor").await;
    PasswordCredential::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(visitor),
        argon_hash: Set(hash_password("pw")),
    }
    .insert(&db)
    .await
    .unwrap();
    let api_token = generate_ticket_secret().expose_secret().clone();
    ApiToken::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(visitor),
        created: Set(OffsetDateTime::now_utc()),
        expiry: Set(OffsetDateTime::now_utc() + time::Duration::hours(1)),
        label: Set("test".into()),
        secret_hash: Set(hash_secret(&api_token)),
    }
    .insert(&db)
    .await
    .unwrap();

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    insert_app(&db, PRIVATE, port, false).await;
    insert_app(&db, PUBLIC, port, true).await;
    insert_other_private_apps(&db, port).await;
    let shared = insert_app(&db, SHARED, port, false).await;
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
    UserRoleAssignment::ActiveModel {
        user_id: Set(visitor),
        role_id: Set(role_id),
        granted_at: Set(Some(OffsetDateTime::now_utc())),
        expires_at: Set(None),
        revoked_at: Set(None),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    TargetRoleAssignment::ActiveModel {
        target_id: Set(shared.id),
        role_id: Set(role_id),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();

    let services = services(db.clone()).await;
    let address: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    {
        let mut config = services.config.lock().await;
        config.store.external_host = Some(BASE.into());
        let http = &mut config.store.http;
        http.external_port = Some(port);
        http.listen = address.into();
        // Each request can come from an address, and over plain HTTP.
        http.client_ip_header = Some("x-test-address".into());
        http.trust_x_forwarded_headers = true;
        if !setup.without_app_domain {
            http.app_domain = APPS.into();
        }
        if setup.message {
            http.unauthenticated_message = Some("Sign in elsewhere.".into());
        }
        if setup.sso_redirect {
            config.store.sso_providers = vec![
                serde_json::from_value(serde_json::json!({
                    "name": "provider",
                    "provider": {
                        "type": "custom",
                        "client_id": "client",
                        "client_secret": "unused",
                        "issuer_url": "http://127.0.0.1:9",
                        "scopes": [],
                    },
                }))
                .unwrap(),
            ];
        }
    }
    if setup.sso_redirect {
        let mut parameters = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        parameters.sso_auto_redirect = Set(true);
        parameters.update(&db).await.unwrap();
    }

    let certificate = rcgen::generate_simple_self_signed(vec![BASE.to_owned()]).unwrap();
    let tls = TlsCertificateAndPrivateKey {
        certificate: TlsCertificateBundle::from_bytes(certificate.cert.pem().into_bytes()).unwrap(),
        private_key: TlsPrivateKey::from_bytes(
            certificate.signing_key.serialize_pem().into_bytes(),
        )
        .unwrap(),
    };
    let server = HTTPProtocolServer::new(&services)
        .bind(address.into(), false, vec![tls])
        .await
        .unwrap();
    tokio::spawn(server);

    let mut gateway = Gateway {
        port,
        db,
        services,
        client: reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            .build()
            .unwrap(),
        visitor,
        shared,
        cookie: String::new(),
        api_token,
        next_address: std::sync::atomic::AtomicU16::new(1),
    };
    let login = gateway
        .client
        .post(format!("https://127.0.0.1:{port}/@warpgate/api/auth/login"))
        .header("host", format!("{BASE}:{port}"))
        .json(&serde_json::json!({"username": "visitor", "password": "pw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 201);
    gateway.cookie = cookie_of(&answer_of(login).await);
    gateway
}

async fn answer_of(response: reqwest::Response) -> Answer {
    Answer {
        status: response.status().as_u16(),
        headers: response
            .headers()
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_str().unwrap().to_owned()))
            .collect(),
        body: response.text().await.unwrap(),
    }
}

/// The session cookie an answer sets.
fn cookie_of(answer: &Answer) -> String {
    answer
        .headers
        .iter()
        .filter(|(key, _)| key == "set-cookie")
        .filter_map(|(_, value)| value.split(';').next())
        .find(|pair| {
            pair.starts_with(&format!("{HOST_SESSION_COOKIE_NAME}=")) && !pair.ends_with('=')
        })
        .expect("a session cookie")
        .to_owned()
}

impl Gateway {
    fn host(&self, label: &str) -> String {
        format!("{label}.{APPS}:{}", self.port)
    }

    /// Asks `host` for `path`, from an address of its own unless `headers`
    /// name one.
    async fn ask(&self, method: &str, host: &str, path: &str, headers: &[(&str, &str)]) -> Answer {
        let n = self
            .next_address
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut request = self
            .client
            .request(
                method.parse().unwrap(),
                format!("https://127.0.0.1:{}{path}", self.port),
            )
            .header("host", host);
        if !headers.iter().any(|(key, _)| *key == "x-test-address") {
            request = request.header("x-test-address", format!("10.9.{}.{}", n >> 8, n & 255));
        }
        for (key, value) in headers {
            request = request.header(*key, *value);
        }
        answer_of(request.send().await.unwrap()).await
    }

    /// Follows a redirect to the sign-in host.
    async fn follow(&self, location: &str, headers: &[(&str, &str)]) -> Answer {
        let origin = format!("https://{BASE}:{}", self.port);
        let path = location
            .strip_prefix(&origin)
            .unwrap_or_else(|| panic!("{location} is not on the sign-in host"));
        self.ask("GET", &format!("{BASE}:{}", self.port), path, headers)
            .await
    }

    fn signed_in(&self) -> Vec<(&str, &str)> {
        [&NAVIGATION[..], &[("cookie", self.cookie.as_str())]].concat()
    }

    /// A session on the shared app's own host, from a whole sign-in.
    async fn session_on_shared(&self) -> String {
        let host = self.host(SHARED);
        let opened = self.ask("GET", &host, "/page", &NAVIGATION).await;
        let nonce = opened.header("set-cookie").unwrap();
        let nonce = nonce.split(';').next().unwrap().to_owned();
        let minted = self.follow(opened.location(), &self.signed_in()).await;
        let origin = format!("https://{host}");
        let path = minted.location().strip_prefix(&origin).unwrap().to_owned();
        let key = minted
            .headers
            .iter()
            .filter(|(key, _)| key == "set-cookie")
            .filter_map(|(_, value)| value.split(';').next())
            .find(|pair| pair.starts_with("__Secure-warpgate-handoff-key-"))
            .expect("the cookie with the token's key");
        let cookies = format!("{nonce}; {key}");
        let redeemed = self
            .ask(
                "GET",
                &host,
                &path,
                &[&NAVIGATION[..], &[("cookie", cookies.as_str())]].concat(),
            )
            .await;
        assert_eq!(redeemed.location(), format!("{origin}/page"));
        cookie_of(&redeemed)
    }

    /// A token minted for the shared app, not yet used.
    async fn token_for_shared(&self) -> String {
        let now = OffsetDateTime::now_utc();
        let host = self.host(SHARED);
        let opened_for = OpenedFor::Target(self.shared.id);
        let opened = crate::handoff::open(&self.db, opened_for, &host, "/page", now)
            .await
            .unwrap()
            .unwrap();
        let session = UserSessionId(Uuid::new_v4());
        crate::handoff::mint(
            &self.db,
            &opened.challenge,
            self.visitor,
            session,
            None,
            None,
            now,
        )
        .await
        .unwrap()
        .unwrap()
    }

    /// The requests that must be answered alike, by what they are.
    fn requests(&self) -> Vec<(String, &'static str, String, Vec<(String, String)>)> {
        let mut requests = vec![];
        let mut add = |what: &str, method, path: &str, headers: &[&[(&str, &str)]]| {
            let headers = headers.concat();
            let own = |headers: &[(&str, &str)]| {
                headers
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect::<Vec<_>>()
            };
            let signed_in = [&headers[..], &[("cookie", self.cookie.as_str())]].concat();
            requests.push((
                format!("{what}: {method} {path}"),
                method,
                path.to_owned(),
                own(&headers),
            ));
            requests.push((
                format!("{what}, with the sign-in host's cookie: {method} {path}"),
                method,
                path.to_owned(),
                own(&signed_in),
            ));
        };
        let nav = &NAVIGATION[..];
        let client = &CLIENT[..];
        for path in [
            "/",
            "/page?token=secret",
            "/cli-auth?port=1&nonce=x",
            "/?login=password",
        ] {
            add("browser", "GET", path, &[nav]);
            add("client", "GET", path, &[client]);
        }
        add("browser", "POST", "/page", &[nav]);
        add("browser", "HEAD", "/page", &[nav]);
        add(
            "fetch",
            "GET",
            "/page",
            &[client, &[("sec-fetch-mode", "cors")]],
        );
        add(
            "plain HTTP",
            "GET",
            "/page",
            &[nav, &[("x-forwarded-proto", "http")]],
        );
        add(
            "websocket",
            "GET",
            "/socket",
            &[
                client,
                &[
                    ("connection", "Upgrade"),
                    ("upgrade", "websocket"),
                    ("sec-websocket-version", "13"),
                    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ],
            ],
        );
        for token in [self.api_token.as_str(), "wrong"] {
            for path in ["/page", "/@warpgate/assets/none.js", "/@warpgate/api/info"] {
                add(
                    "API token",
                    "GET",
                    path,
                    &[client, &[("x-warpgate-token", token)]],
                );
            }
        }
        add("wrong ticket", "GET", "/page?warpgate-ticket=wrong", &[nav]);
        add(
            "another app's ticket",
            "GET",
            "/page?warpgate-ticket=ticket-secret",
            &[nav],
        );
        add(
            "another app's ticket",
            "GET",
            "/page",
            &[client, &[("authorization", "Warpgate ticket-secret")]],
        );
        add(
            "another app's ticket",
            "GET",
            "/@warpgate/assets/none.js",
            &[client, &[("authorization", "Warpgate ticket-secret")]],
        );

        for path in [
            "/page?login=password",
            "/page?login_error=x",
            "/page?warpgate-target=target-cccc",
            "/client.js",
        ] {
            add("browser", "GET", path, &[nav]);
            add("client", "GET", path, &[client]);
        }
        for path in [
            "/ws",
            "/page?warpgate-ticket=ticket-secret",
            "/@warpgate/api/auth/web-auth-requests/stream",
            "/@warpgate/api/web-ssh/sessions/x/stream",
            "/@warpgate/api/web-desktop/sessions/x/stream",
        ] {
            add("upgrade", "GET", path, &[&UPGRADE]);
        }
        let origin = [("origin", "https://elsewhere.test")];
        add(
            "upgrade from another site",
            "GET",
            "/ws",
            &[&UPGRADE, &origin],
        );

        for prefix in ["/@warpgate", "/_warpgate"] {
            for path in [
                "/api/logo",
                "/api/playground",
                "/api/openapi.json",
                "/api/targets",
                "/api/sso/providers",
                "/api/sso/auto-start",
                "/api/sso/providers/provider/start",
                "/api/sso/return",
                "/api/auth/web-auth-requests",
                "/admin/api/targets",
                "/no-such-route",
            ] {
                let path = format!("{prefix}{path}");
                add("browser", "GET", &path, &[nav]);
                add("client", "GET", &path, &[client]);
            }
            for path in [
                "/api/auth/login",
                "/api/auth/otp",
                "/api/auth/sign-out",
                "/api/sso/logout",
            ] {
                add("client", "POST", &format!("{prefix}{path}"), &[client]);
            }
            for path in [
                "",
                "/",
                "/admin",
                "/assets/index.js",
                "/assets/brand.svg",
                "/api/info",
                "/api/health",
                "/api/auth/state",
                "/api/auth/logout",
                "/api/auth/sign-out",
                "/admin/api/users",
                "/handoff",
                "/handoff?token=x",
                "/handoff?warpgate-handoff=x",
                "/handoff/start?challenge=x",
                "/handoff/begin",
                "/handoff/begin?next=/page",
                "/handoff/begin?next=/page&login=password",
                "/handoff/begin?next=//elsewhere.test/",
                "/handoff/begin?next=https://elsewhere.test/",
                "/handoff/begin?next=/%5Celsewhere.test/",
                "/handoff/begin?next=/%252F/elsewhere.test/",
            ] {
                let path = format!("{prefix}{path}");
                add("browser", "GET", &path, &[nav]);
                add("client", "GET", &path, &[client]);
            }
            let framed = [NAVIGATION[0], NAVIGATION[1], ("sec-fetch-dest", "iframe")];
            add(
                "frame",
                "GET",
                &format!("{prefix}/handoff/begin?next=/"),
                &[&framed],
            );
            add(
                "client",
                "POST",
                &format!("{prefix}/handoff/begin?next=/"),
                &[client],
            );
            let logout = format!("{prefix}/api/auth/logout");
            add("client", "POST", &logout, &[client]);
            add(
                "another site",
                "POST",
                &logout,
                &[client, &[("origin", "https://elsewhere.test")]],
            );
        }
        requests
    }

    /// The names of the requests whose answers differ between the private app
    /// and the unknown name, each with both answers.
    async fn differences(&self) -> Vec<String> {
        self.differences_of(PRIVATE, &SPELLINGS).await
    }

    /// [`Self::differences`] for the private app `label`, with its name also
    /// written in the ways `spellings` lists.
    async fn differences_of(&self, label: &str, spellings: &[(&str, Spelling)]) -> Vec<String> {
        let mut differences = vec![];
        let mut compare = |what: &str, private: &Answer, unknown: &Answer| {
            let (private, unknown) = (private.comparable(label), unknown.comparable(UNKNOWN));
            if private != unknown {
                differences.push(format!(
                    "{what}\n  private: {private:?}\n  unknown: {unknown:?}\n"
                ));
            }
        };
        let usual: (&str, Spelling) = ("", |label, port| format!("{label}.{APPS}:{port}"));
        for (spelling, host) in [usual].into_iter().chain(spellings.iter().copied()) {
            let named = |what: &str| match spelling {
                "" => what.to_owned(),
                _ => format!("{spelling}, {what}"),
            };
            let (private_host, unknown_host) = (host(label, self.port), host(UNKNOWN, self.port));
            for (what, method, path, headers) in self.requests() {
                if !spelling.is_empty() && !SPELLED_PATHS.contains(&path.as_str()) {
                    continue;
                }
                let what = named(&what);
                let headers: Vec<_> = headers
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str()))
                    .collect();
                let private = self.ask(method, &private_host, &path, &headers).await;
                let unknown = self.ask(method, &unknown_host, &path, &headers).await;
                compare(&what, &private, &unknown);

                // On to the sign-in host, signed out and signed in.
                let next = |answer: &Answer| {
                    answer
                        .header("location")
                        .filter(|location| location.contains("/@warpgate/handoff/start"))
                        .map(str::to_owned)
                };
                if let (Some(private), Some(unknown)) = (next(&private), next(&unknown)) {
                    for headers in [NAVIGATION.to_vec(), self.signed_in(), CLIENT.to_vec()] {
                        let private = self.follow(&private, &headers).await;
                        let unknown = self.follow(&unknown, &headers).await;
                        compare(
                            &format!("{what}, then the sign-in host"),
                            &private,
                            &unknown,
                        );
                    }
                }
            }
            // A token made for another app is spent on either.
            let mut answers = vec![];
            for host in [&private_host, &unknown_host] {
                let token = self.token_for_shared().await;
                let path = format!("/@warpgate/handoff?warpgate-handoff={token}");
                answers.push(self.ask("GET", host, &path, &NAVIGATION).await);
            }
            compare(&named("another app's token"), &answers[0], &answers[1]);
        }
        differences
    }
}

async fn insert_ticket_for_shared(gateway: &Gateway) {
    Ticket::ActiveModel {
        id: Set(Uuid::new_v4()),
        secret_hash: Set(hash_secret("ticket-secret")),
        user_id: Set(gateway.visitor),
        description: Set(String::new()),
        target_id: Set(gateway.shared.id),
        uses_left: Set(None),
        origin: Set(Ticket::TicketOrigin::AdminIssued),
        expiry: Set(None),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&gateway.db)
    .await
    .unwrap();
}

/// Every request, signed out and signed in, with the single sign-on redirect
/// off and on, gets the same answer on a private app and on an unknown name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_app_and_an_unknown_name_answer_alike() {
    for sso_redirect in [false, true] {
        let gateway = gateway(Setup {
            sso_redirect,
            ..Default::default()
        })
        .await;
        insert_ticket_for_shared(&gateway).await;
        let differences = gateway.differences().await;
        assert!(
            differences.is_empty(),
            "sso_redirect={sso_redirect}, {} differ:\n{}",
            differences.len(),
            differences.join("\n")
        );

        // What they were compared on is what is meant: a sign-in, then the page.
        let opened = gateway
            .ask("GET", &gateway.host(UNKNOWN), "/page", &NAVIGATION)
            .await;
        assert_eq!(opened.status, 303);
        let page = gateway
            .follow(opened.location(), &gateway.signed_in())
            .await;
        assert_eq!(page.status, 404);
        assert!(page.body.contains("You can't open this page"), "{page:?}");
        assert!(page.body.contains("<b>visitor</b>"), "{page:?}");
        for (spelling, host) in SPELLINGS {
            for label in [PRIVATE, UNKNOWN] {
                let host = host(label, gateway.port);
                let opened = gateway.ask("GET", &host, "/page", &NAVIGATION).await;
                assert_eq!(opened.status, 303, "{spelling}: {host}");
                let page = gateway
                    .follow(opened.location(), &gateway.signed_in())
                    .await;
                assert_eq!(page.status, 404, "{spelling}: {host}");
            }
        }
        // The sign-outs above ended nothing on the sign-in host.
        for label in [PRIVATE, UNKNOWN] {
            let asset = "/@warpgate/assets/none.js";
            let answer = gateway
                .ask("GET", &gateway.host(label), asset, &NAVIGATION)
                .await;
            assert_eq!((answer.status, answer.body.as_str()), (404, "not found"));
        }
        // Of what an unknown name was opened for, nothing is kept.
        let kept: BTreeSet<String> = HttpHandoff::Entity::find()
            .all(&gateway.db)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.target_id == HttpHandoff::NO_TARGET)
            .map(|row| row.next)
            .collect();
        assert_eq!(kept, BTreeSet::from(["/".to_owned()]));
    }
}

/// The other kinds of private app, and a gateway that shows a message instead
/// of a sign-in, show nothing either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_kind_of_private_app_answers_alike() {
    for (message, labels) in [
        (false, &[REFUSED, APPROVED, LIMITED][..]),
        (true, &[PRIVATE, REFUSED][..]),
    ] {
        let gateway = gateway(Setup {
            message,
            ..Default::default()
        })
        .await;
        insert_ticket_for_shared(&gateway).await;
        for label in labels {
            let differences = gateway.differences_of(label, &[]).await;
            assert!(
                differences.is_empty(),
                "message={message}, {label}, {} differ:\n{}",
                differences.len(),
                differences.join("\n")
            );
        }
    }
}

/// The comparison notices: without `http.app_domain`, where nothing changed,
/// it finds the known differences.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_an_app_domain_the_two_differ_as_before() {
    let gateway = gateway(Setup {
        without_app_domain: true,
        ..Default::default()
    })
    .await;
    insert_ticket_for_shared(&gateway).await;
    let differences = gateway.differences().await.join("\n");
    for known in [
        "browser: GET /page?token=secret\n",
        "browser: GET /cli-auth?port=1&nonce=x\n",
        "browser: GET /@warpgate/api/health\n",
        "client: GET /@warpgate/assets/index.js\n",
        "browser: GET /@warpgate/handoff/begin?next=/page\n",
        "client: POST /@warpgate/api/auth/logout\n",
        "another app's token\n",
    ] {
        assert!(differences.contains(known), "{known} was not noticed");
    }
    assert!(!differences.contains("\nclient: GET /page?token=secret\n"));
    // Capitals name the same target, so they are noticed too. Written any
    // other way neither name has a target, and the page is answered alike.
    // (The health address isn't looked at: here it answers with its age in
    // seconds, which can change between two requests.)
    for (spelling, _) in SPELLINGS {
        let page = format!("{spelling}, browser: GET /page?token=secret\n");
        assert_eq!(
            differences.contains(&page),
            spelling == "capitals",
            "{spelling}: {differences}"
        );
    }
}

/// Only one label under the app domain counts. Other names under the
/// gateway's own domain serve none of its routes, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_names_are_answered_as_before() {
    let gateway = gateway(Setup::default()).await;
    for name in ["a.b.apps", "apps", "a_b.apps", "-a.apps", "other"] {
        let host = format!("{name}.{BASE}:{}", gateway.port);
        let opened = gateway.ask("GET", &host, "/page", &NAVIGATION).await;
        assert_eq!(opened.status, 307, "{name}");
        let login = format!("https://{BASE}:{}/@warpgate#/login", gateway.port);
        assert_eq!(opened.location(), login, "{name}");
        for path in ["/@warpgate", "/@warpgate/handoff/begin?next=/"] {
            let answer = gateway.ask("GET", &host, path, &NAVIGATION).await;
            assert_eq!(answer.status, 404, "{name}{path}");
        }
    }
    // The gateway's own hosts keep their liveness route.
    for host in [format!("{BASE}:{}", gateway.port), "127.0.0.1".to_owned()] {
        let answer = gateway
            .ask("GET", &host, "/@warpgate/api/health", &CLIENT)
            .await;
        assert_eq!(answer.status, 200, "{host}");
    }
    // A public app opens without a sign-in, and keeps Warpgate's assets: a
    // missing one is answered by them, without the text of a refusal.
    let public = gateway.host(PUBLIC);
    let answer = gateway.ask("GET", &public, "/page", &CLIENT).await;
    assert_eq!(answer.status, 502);
    let asset = "/@warpgate/assets/none.js";
    let answer = gateway.ask("GET", &public, asset, &CLIENT).await;
    assert_eq!((answer.status, answer.body.as_str()), (404, ""));
}

/// The limits show nothing either: the full store, one name's share and the
/// address's rate are the same for both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_limits_are_the_same_for_both() {
    let gateway = gateway(Setup::default()).await;
    let (private, unknown) = (gateway.host(PRIVATE), gateway.host(UNKNOWN));

    // One address's 60 a minute are for both together. The limit refills
    // meanwhile, so the exact number is left open.
    let from_one = [&NAVIGATION[..], &[("x-test-address", "192.0.2.7")]].concat();
    let mut opened = 0;
    let mut refusals: [Option<Answer>; 2] = [None, None];
    while refusals.iter().any(Option::is_none) {
        for (refusal, host) in refusals.iter_mut().zip([&private, &unknown]) {
            let answer = gateway.ask("GET", host, "/page", &from_one).await;
            if answer.status == 429 {
                *refusal = Some(answer);
            } else {
                assert_eq!(answer.status, 303);
                opened += 1;
            }
        }
        assert!(opened < 110, "each kind had a limit of its own");
    }
    assert!(opened >= 60, "{opened}");
    let [Some(a), Some(b)] = refusals else {
        unreachable!()
    };
    assert_eq!(a.comparable(PRIVATE), b.comparable(UNKNOWN));

    let same_refusal = async |what: &str, private: &str, unknown: &str| {
        let private = gateway.ask("GET", private, "/page", &NAVIGATION).await;
        let unknown = gateway.ask("GET", unknown, "/page", &NAVIGATION).await;
        assert_eq!(private.status, 503, "{what}");
        assert_eq!(
            private.comparable(PRIVATE),
            unknown.comparable(UNKNOWN),
            "{what}"
        );
    };
    fill(
        &gateway.db,
        &private,
        TargetId(Uuid::new_v4()),
        MAX_STORED_PER_HOST,
    )
    .await;
    fill(
        &gateway.db,
        &unknown,
        HttpHandoff::NO_TARGET,
        MAX_STORED_PER_HOST,
    )
    .await;
    same_refusal("one name's share", &private, &unknown).await;

    HttpHandoff::Entity::delete_many()
        .exec(&gateway.db)
        .await
        .unwrap();
    let answer = gateway.ask("GET", &private, "/page", &NAVIGATION).await;
    assert_eq!(answer.status, 303);
    fill(
        &gateway.db,
        "elsewhere.test",
        TargetId(Uuid::new_v4()),
        MAX_STORED,
    )
    .await;
    same_refusal("the full store", &private, &unknown).await;
}

/// Stores `count` waiting handoffs.
async fn fill(db: &DatabaseConnection, hostname: &str, target_id: TargetId, count: u64) {
    let expires = OffsetDateTime::now_utc() + time::Duration::minutes(2);
    let rows: Vec<_> = (0..count)
        .map(|_| HttpHandoff::ActiveModel {
            challenge_hash: Set(Uuid::new_v4().to_string()),
            token_hash: Set(None),
            nonce_hash: Set(String::new()),
            hostname: Set(hostname.to_owned()),
            target_id: Set(target_id),
            next: Set("/".into()),
            user_id: Set(None),
            user_session_id: Set(None),
            last_sso_at: Set(None),
            signed_in_at: Set(None),
            expires: Set(expires),
        })
        .collect();
    for rows in rows.chunks(500) {
        HttpHandoff::Entity::insert_many(rows.to_vec())
            .exec_without_returning(db)
            .await
            .unwrap();
    }
}

/// A visitor whose access ends, or whose app goes, while they hold a session
/// on its host goes the way an unknown name's visitor goes. Until then the
/// session keeps what it had: the gateway's assets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_that_ends_leads_to_the_same_page() {
    for app_goes in [false, true] {
        let gateway = gateway(Setup::default()).await;
        let session = gateway.session_on_shared().await;
        let shared = gateway.host(SHARED);
        let with_session = [&NAVIGATION[..], &[("cookie", session.as_str())]].concat();

        // The session opens the app, which does not answer here, and the
        // assets, which have no such file: neither is a refusal.
        let answer = gateway.ask("GET", &shared, "/page", &with_session).await;
        assert_eq!(answer.status, 502);
        let asset = "/@warpgate/assets/none.js";
        let answer = gateway.ask("GET", &shared, asset, &with_session).await;
        assert_eq!((answer.status, answer.body.as_str()), (404, ""));
        let answer = gateway.ask("GET", &shared, asset, &NAVIGATION).await;
        assert_eq!((answer.status, answer.body.as_str()), (404, "not found"));

        TargetRoleAssignment::Entity::delete_many()
            .exec(&gateway.db)
            .await
            .unwrap();
        if app_goes {
            gateway.shared.clone().delete(&gateway.db).await.unwrap();
        }

        let mut ends = vec![];
        for (label, headers) in [(SHARED, &with_session[..]), (UNKNOWN, &NAVIGATION[..])] {
            let opened = gateway
                .ask("GET", &gateway.host(label), "/page", headers)
                .await;
            let page = gateway
                .follow(opened.location(), &gateway.signed_in())
                .await;
            assert_eq!(page.header("location"), None, "it goes round");
            ends.push((
                opened.status,
                without_secrets(opened.location()),
                page.comparable(label),
            ));
        }
        assert_eq!(ends[0], ends[1], "app_goes={app_goes}");
        assert!(ends[0].2.body.contains("You can't open this page"));
    }
}

/// Everything Warpgate logs on this thread, the fields of spans included.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<String>>);

impl tracing::field::Visit for Log {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0.lock().unwrap(), "{}={value:?} ", field.name());
    }
}

impl tracing::Subscriber for Log {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        // Not the HTTP client of this test, nor the libraries' own traces.
        metadata.target().starts_with("warpgate")
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        span.record(&mut self.clone());
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        values.record(&mut self.clone());
    }

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        event.record(&mut self.clone());
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The query of a mistyped address, which can hold a token, is in no later
/// address, on no page and in no log line.
#[test]
fn the_query_of_an_unknown_name_goes_nowhere() {
    let log = Log::default();
    let _guard = tracing::subscriber::set_default(log.clone());
    // One thread, so that everything the gateway does is logged here.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let gateway = gateway(Setup::default()).await;
        let host = gateway.host(UNKNOWN);
        let paths = [
            "/page?token=secret-in-the-query",
            "/@warpgate/handoff/begin?next=/page%3Ftoken%3Dsecret-in-the-query",
        ];
        // Twice: a log call that another test reaches first, with nothing
        // listening, stays silent until it is asked again (see `logged`). The
        // first round reaches them all, the second is heard whole.
        for path in [paths, paths].concat() {
            tracing::callsite::rebuild_interest_cache();
            let opened = gateway.ask("GET", &host, path, &NAVIGATION).await;
            assert_eq!(opened.status, 303);
            let sign_in = gateway.follow(opened.location(), &NAVIGATION).await;
            assert!(sign_in.location().starts_with("/@warpgate#/login"));
            let page = gateway
                .follow(opened.location(), &gateway.signed_in())
                .await;
            assert_eq!(page.status, 404);
            for answer in [opened, sign_in, page] {
                assert!(
                    !format!("{answer:?}").contains("secret-in-the-query"),
                    "{answer:?}"
                );
            }
        }
        // Past the name's limit nothing is logged for each request either.
        fill(
            &gateway.db,
            &host,
            HttpHandoff::NO_TARGET,
            MAX_STORED_PER_HOST,
        )
        .await;
        tracing::callsite::rebuild_interest_cache();
        let refused = gateway.ask("GET", &host, "/page", &NAVIGATION).await;
        assert_eq!(refused.status, 503);
        let _counting = crate::app_names::COUNTING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::app_names::report_openings();
        tracing::callsite::rebuild_interest_cache();
        crate::app_names::count_opening(&host);
        crate::app_names::report_openings();
        assert_eq!(
            gateway.services.config.lock().await.store.http.app_domain,
            APPS
        );
    });
    let log = log.0.lock().unwrap();
    assert!(log.contains("/@warpgate/handoff/start"), "{log}");
    assert!(log.contains("no target is bound to"), "{log}");
    assert!(!log.contains("secret-in-the-query"), "{log}");
    assert!(!log.contains("Refused to open a target-host"), "{log}");
}
