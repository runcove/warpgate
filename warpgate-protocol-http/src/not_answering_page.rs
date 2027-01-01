//! The page a browser gets when nothing answers at the target's address: the
//! app isn't running, or its machine can't be reached.
//!
//! It is served only after the request was admitted to the target, so it tells
//! nobody that a target exists who could not open it. It says what to do next
//! and never why the connection failed: the reason goes to the log. It loads
//! nothing, from `/@warpgate/assets` or anywhere else.

use std::error::Error as StdError;
use std::io::ErrorKind;
use std::sync::LazyLock;

use data_encoding::BASE64;
use http::{Method, StatusCode, header};
use poem::error::ResponseError;
use poem::{Request, Response};
use sha2::{Digest, Sha256};
use warpgate_common_http::ext::is_navigation_request;
use warpgate_common_http::insert_security_headers;
use warpgate_common_http::logging::log_request_error;

/// The target's Unix socket does not exist: the app that would create it is
/// not running. Shown as the plain 502 where the page is not.
#[derive(Debug, thiserror::Error)]
#[error("The target's Unix socket cannot be used: {0}")]
pub(crate) struct UnixSocketMissing(pub(crate) String);

impl ResponseError for UnixSocketMissing {
    fn status(&self) -> StatusCode {
        StatusCode::BAD_GATEWAY
    }
}

/// Light, or dark where the visitor's computer is set to dark.
const STYLE: &str = "\
:root{color-scheme:light dark}\
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;\
background:#fff;color:#101828;font:16px/1.5 ui-sans-serif,system-ui,sans-serif}\
main{box-sizing:border-box;width:100%;max-width:30rem;padding:1.5rem}\
h1{margin:0;font-size:1.25rem;line-height:1.3;font-weight:600}\
p{margin:.6rem 0 0;color:#364153;font-size:.9375rem}\
a{display:inline-block;margin-top:1.1rem;padding:.6rem 1rem;border:1px solid #d1d5dc;\
border-radius:.375rem;color:#101828;font-size:.9375rem;font-weight:500;text-decoration:none}\
a:hover{background:#f9fafb}\
a:focus-visible{outline:2px solid #101828;outline-offset:2px}\
@media(prefers-color-scheme:dark){\
body{background:#101828;color:#f9fafb}\
p{color:#d1d5dc}\
a{border-color:#4a5565;color:#f9fafb}\
a:hover{background:#1e2939}\
a:focus-visible{outline-color:#f9fafb}}";

/// Opens the address again every five seconds, only while the page is in view
/// and for ten minutes at most: a tab left open must not send requests to the
/// target for ever, since that can keep an idle machine from going to sleep.
///
/// The time of the first check is kept in the tab's session storage, because
/// each check loads the page anew. A pause of five minutes starts over.
const SCRIPT: &str = "\
(()=>{\
const key='not-answering-page',every=5e3,limit=6e5,pause=3e5;\
let first;\
try{\
const now=Date.now(),[f,last]=(sessionStorage.getItem(key)||'').split(' ').map(Number);\
first=now-last<pause?f:now;\
if(now-first>=limit){sessionStorage.removeItem(key);return}\
sessionStorage.setItem(key,first+' '+now)\
}catch{return}\
document.getElementById('next').textContent=\
'This page checks again every few seconds and opens the app when it answers.';\
const check=()=>{\
if(document.hidden){document.addEventListener('visibilitychange',check,{once:true});return}\
try{sessionStorage.setItem(key,first+' '+Date.now())}catch{return}\
location.reload()\
};\
setTimeout(check,every)\
})()";

/// Only the page's own style and script run, each by its hash.
static CONTENT_SECURITY_POLICY: LazyLock<String> = LazyLock::new(|| {
    let hash = |text: &str| BASE64.encode(&Sha256::digest(text.as_bytes()));
    format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
        hash(STYLE),
        hash(SCRIPT),
    )
});

/// The page for a request to the target that failed with `error`, or `None`
/// where the request keeps its current answer: something did answer at the
/// target's address, or the request is not a browser navigation (an API call
/// keeps its short text). The status is 502 either way.
///
/// The error, which the page leaves out, is logged here.
pub(crate) fn not_answering_page(
    req: &Request,
    client_ip: Option<&str>,
    error: &poem::Error,
) -> Option<Response> {
    if !is_navigation_request(req) || !nothing_answers(error) {
        return None;
    }
    log_request_error(req.method(), req.original_uri(), client_ip, error);

    let mut response = Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .content_type("text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            header::CONTENT_SECURITY_POLICY,
            CONTENT_SECURITY_POLICY.as_str(),
        )
        // Loading the page again would repeat anything but a GET.
        .body(page_html(req.method() == Method::GET));
    // The target's routes are outside the middleware that adds these.
    insert_security_headers(response.headers_mut());
    Some(response)
}

/// Whether `error` means that nothing took the connection. A target that took
/// it and then failed (a TLS error, a broken answer) is a different problem,
/// and so is a name that does not resolve: neither is fixed by starting the
/// app or by waiting.
fn nothing_answers(error: &poem::Error) -> bool {
    if error.is::<UnixSocketMissing>() {
        return true;
    }
    let Some(error) = error
        .downcast_ref::<reqwest::Error>()
        .filter(|error| error.is_connect())
    else {
        return false;
    };
    std::iter::successors(error.source(), |&error| error.source())
        .filter_map(|error| error.downcast_ref::<std::io::Error>())
        .any(|error| {
            matches!(
                error.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::TimedOut
            )
        })
}

/// Nothing from the request or the target is on the page. The link's empty
/// address is the page's own.
fn page_html(checks_again: bool) -> String {
    let script = if checks_again {
        format!("<script>{SCRIPT}</script>\n")
    } else {
        String::new()
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>This page isn't up right now</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n\
         <h1>This page isn't up right now</h1>\n\
         <p>The address is right and you may open it, but the app behind it is not answering.</p>\n\
         <p id=\"next\">Try again in a moment. If it stays like this, ask the person who runs the app.</p>\n\
         <a href=\"\">Try now</a>\n</main>\n{script}</body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests {
    use poem::session::ServerSession;
    use poem::test::TestClient;
    use poem::{Endpoint, EndpointExt, Route};
    use sea_orm::ActiveModelTrait;
    use sea_orm::ActiveValue::Set;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use warpgate_common_http::auth::UnauthenticatedRequestContext;
    use warpgate_common_http::errors::render_errors;
    use warpgate_common_http::test_log::logged;
    use warpgate_db_entities::Target;

    use super::*;
    use crate::client_cache::HttpClientCache;
    use crate::common::{inject_request_authorization, page_auth, session_cookie_config};
    use crate::session::SessionStore;
    use crate::session_storage::SharedSessionStorage;
    use crate::test_db::{memory_db, services};

    const HOST: &str = "app.example.com";
    const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

    /// A public target at `url`, behind the endpoints a request for it passes
    /// in production (`lib.rs`), the error renderer included.
    async fn gateway(url: &str) -> TestClient<impl Endpoint + use<>> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let db = memory_db().await;
        Target::ActiveModel {
            id: Set(warpgate_common::TargetId(uuid::Uuid::new_v4())),
            name: Set("target-name-sentinel".into()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Http),
            options: Set(serde_json::json!({
                "http": {"url": url, "external_host": HOST, "public": true}
            })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            creator_user_id: Set(None),
            provider: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let services = services(db.clone()).await;
        services.config.lock().await.store.external_host = Some("warp.example.com".into());
        let ctx = UnauthenticatedRequestContext::new(services).await;
        let storage = SharedSessionStorage::new(db);
        TestClient::new(
            Route::new()
                .nest_no_strip(
                    "/",
                    page_auth(crate::catchall::catchall_endpoint).around(render_errors),
                )
                .around(inject_request_authorization)
                .data(SessionStore::new())
                .data(HttpClientCache::new(std::time::Duration::MAX))
                .data(ctx)
                .data(storage.clone())
                .with(ServerSession::new(session_cookie_config(), storage)),
        )
    }

    /// An address nothing listens on: the port was free a moment ago.
    fn closed_port() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    }

    /// A server that reads each request and answers with `answer`, as is.
    async fn upstream(answer: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.read(&mut [0; 4096]).await;
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        address.to_string()
    }

    async fn open(cli: &TestClient<impl Endpoint>, method: Method, accept: &str) -> Response {
        cli.request(method, "/path-sentinel?q=query-sentinel")
            .header("host", HOST)
            .header("accept", accept)
            .send()
            .await
            .0
    }

    async fn body(response: Response) -> String {
        response.into_body().into_string().await.unwrap()
    }

    #[tokio::test]
    async fn a_browser_gets_the_page_when_nothing_listens() {
        let url = closed_port();
        let cli = gateway(&url).await;
        let response = open(&cli, Method::GET, BROWSER_ACCEPT).await;

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(response.content_type(), Some("text/html; charset=utf-8"));
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(response.header("referrer-policy"), Some("same-origin"));
        assert_eq!(response.header("x-frame-options"), Some("SAMEORIGIN"));
        assert_eq!(response.header("set-cookie"), None);

        let policy = response
            .header("content-security-policy")
            .unwrap()
            .to_owned();
        let html = body(response).await;
        assert!(
            html.contains("<h1>This page isn't up right now</h1>"),
            "{html}"
        );
        assert!(html.contains("<a href=\"\">Try now</a>"), "{html}");
        // It loads nothing, Warpgate's own assets included: a visitor may see
        // it without a session on this host.
        assert!(CONTENT_SECURITY_POLICY.starts_with("default-src 'none';"));
        assert_eq!(policy, *CONTENT_SECURITY_POLICY);
        for loads in ["/@warpgate", "src=", "<link", "url(", "@import"] {
            assert!(!html.contains(loads), "{loads} is on the page: {html}");
        }
        // Neither the request, nor the target, nor the reason is on it.
        for leaked in [
            "sentinel",
            HOST,
            "127.0.0.1",
            url.rsplit(':').next().unwrap(),
            "refused",
            "Bad Gateway",
        ] {
            assert!(!html.contains(leaked), "{leaked} is on the page: {html}");
        }
    }

    #[tokio::test]
    async fn a_program_keeps_its_short_text_and_status() {
        let cli = gateway(&closed_port()).await;
        for accept in ["*/*", "application/json"] {
            let response = open(&cli, Method::GET, accept).await;
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_ne!(response.content_type(), Some("text/html; charset=utf-8"));
            let text = body(response).await;
            assert!(text.starts_with("Bad Gateway (reference: "), "{text}");
        }
        // A script on a page asks for HTML, but is not the browser itself.
        let response = cli
            .get("/")
            .header("host", HOST)
            .header("accept", BROWSER_ACCEPT)
            .header("sec-fetch-mode", "cors")
            .send()
            .await
            .0;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(body(response).await.starts_with("Bad Gateway"));
    }

    /// Loading the page again after a form was sent would send no form, or
    /// send it twice: only a page that was opened checks by itself.
    #[tokio::test]
    async fn only_a_get_checks_again_by_itself() {
        let cli = gateway(&closed_port()).await;
        let opened = body(open(&cli, Method::GET, BROWSER_ACCEPT).await).await;
        assert!(opened.contains("<script>"), "{opened}");
        let sent = open(&cli, Method::POST, BROWSER_ACCEPT).await;
        assert_eq!(sent.status(), StatusCode::BAD_GATEWAY);
        let sent = body(sent).await;
        assert!(sent.contains("<h1>This page isn't up right now</h1>"));
        assert!(!sent.contains("<script>"), "{sent}");
    }

    /// What the target answers is passed on, its own 502 included.
    #[tokio::test]
    async fn an_answer_of_the_target_is_not_replaced() {
        const ANSWER: &str = "HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain\r\n\
                              content-length: 7\r\nconnection: close\r\n\r\nmine-ok";
        let cli = gateway(&format!("http://{}", upstream(ANSWER).await)).await;
        let response = open(&cli, Method::GET, BROWSER_ACCEPT).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(body(response).await, "mine-ok");
    }

    /// The target closes each connection when a second request comes on it, as
    /// one that was paused does: the browser still gets the page.
    #[tokio::test]
    async fn a_connection_the_target_closed_does_not_reach_the_browser() {
        const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nmine-ok";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = stream.read(&mut [0; 4096]).await;
                    let _ = stream.write_all(ANSWER).await;
                    let _ = stream.read(&mut [0; 4096]).await;
                });
            }
        });
        let cli = gateway(&url).await;
        for _ in 0..2 {
            let response = open(&cli, Method::GET, BROWSER_ACCEPT).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(body(response).await, "mine-ok");
            // The connection goes back to the pool in the background.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    /// Something took the connection, so "is not answering" would send the
    /// reader the wrong way: a broken answer, and an app without TLS behind a
    /// target that wants it.
    #[tokio::test]
    async fn a_target_that_answers_badly_keeps_the_general_error() {
        let broken = upstream("this is not HTTP\r\n\r\n").await;
        for url in [format!("http://{broken}"), format!("https://{broken}")] {
            let cli = gateway(&url).await;
            let response = open(&cli, Method::GET, BROWSER_ACCEPT).await;
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{url}");
            let html = body(response).await;
            assert!(html.contains("<h1>Request failed</h1>"), "{url}: {html}");
        }
    }

    #[test]
    fn a_missing_unix_socket_gets_the_page() {
        let navigation = Request::builder().header("accept", BROWSER_ACCEPT).finish();
        let missing = UnixSocketMissing("reason-sentinel".into()).into();
        let page = not_answering_page(&navigation, None, &missing).expect("the page");
        assert_eq!(page.status(), StatusCode::BAD_GATEWAY);

        let refused = poem::Error::from_string("open to others", StatusCode::BAD_GATEWAY);
        assert!(not_answering_page(&navigation, None, &refused).is_none());
    }

    /// The reason the page leaves out is in the log, without the query.
    #[test]
    fn the_reason_is_logged() {
        // The log has the request's original address, which a served request
        // carries and `Request::builder` leaves at `/`.
        let (served, ()) = poem::http::Request::builder()
            .uri("/x?token=query-sentinel")
            .header("accept", BROWSER_ACCEPT)
            .body(())
            .unwrap()
            .into_parts();
        let navigation = Request::from_parts(
            poem::RequestParts::from((
                served,
                poem::web::LocalAddr::default(),
                poem::web::RemoteAddr::default(),
                poem::http::uri::Scheme::HTTP,
            )),
            poem::Body::empty(),
        );
        let missing = UnixSocketMissing("reason-sentinel".into()).into();
        let line = logged(|| {
            not_answering_page(&navigation, Some("192.0.2.1"), &missing);
        });
        assert!(line.contains("Request failed"), "{line}");
        assert!(line.contains("reason-sentinel"), "{line}");
        assert!(line.contains("/x?token=redacted"), "{line}");
        assert!(!line.contains("query-sentinel"), "{line}");
    }

    /// The policy allows exactly the style and the script the page carries.
    #[test]
    fn the_policy_matches_the_page() {
        let html = page_html(true);
        let between = |open: &str, close: &str| {
            let (_, rest) = html.split_once(open).unwrap();
            rest.split_once(close).unwrap().0.to_owned()
        };
        for (directive, text) in [
            ("style-src", between("<style>", "</style>")),
            ("script-src", between("<script>", "</script>")),
        ] {
            let hash = BASE64.encode(&Sha256::digest(text.as_bytes()));
            assert!(
                CONTENT_SECURITY_POLICY.contains(&format!("{directive} 'sha256-{hash}'")),
                "{directive}"
            );
        }
        assert!(CONTENT_SECURITY_POLICY.starts_with("default-src 'none';"));
        assert!(!CONTENT_SECURITY_POLICY.contains("unsafe"));
    }
}
