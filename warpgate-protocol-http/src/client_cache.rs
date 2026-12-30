use std::cell::Cell;
use std::error::Error as StdError;
use std::io::ErrorKind;
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context, Result};
use http::Method;
use reqwest::Url;
use reqwest::redirect::Policy;
use tower_layer::Layer;
use tower_service::Service;
use tracing::{debug, warn};
use warpgate_common::TargetHTTPOptions;
use warpgate_common_cache::Cache;
use warpgate_tls::{TlsMode, UnencryptedHttp, http_client_builder};

/// Shorter than the 5 s after which common app servers (Node, Apache, uvicorn)
/// close an idle connection. A machine paused for longer than that closes it
/// only once it runs again, just as the request that woke it arrives.
const HTTP_CLIENT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(4);

const HTTP_CLIENT_POOL_MAX_IDLE_PER_HOST: usize = 16;

/// Key = target name
pub type HttpClientCache = Cache<String, TargetHTTPOptions, reqwest::Client>;

tokio::task_local! {
    /// Whether the request this task is sending had a connection opened for it.
    static OPENED_CONNECTION: Cell<bool>;
}

/// Notes in [`OPENED_CONNECTION`] that a connection is being opened. The client
/// does not tell otherwise whether a request went out on a reused one.
#[derive(Clone)]
struct NoteConnect<S>(S);

#[derive(Clone)]
struct NoteConnectLayer;

impl<S> Layer<S> for NoteConnectLayer {
    type Service = NoteConnect<S>;

    fn layer(&self, inner: S) -> Self::Service {
        NoteConnect(inner)
    }
}

impl<S: Service<R>, R> Service<R> for NoteConnect<S> {
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: R) -> Self::Future {
        // Not set when the client opens a connection in the background.
        let _ = OPENED_CONNECTION.try_with(|opened| opened.set(true));
        self.0.call(request)
    }
}

/// Sends `request` with `client`, the client built for `options`.
///
/// A GET or HEAD without a body is sent once more, on a new connection, when a
/// reused connection broke before the answer: the target had most likely closed
/// it as idle. The client itself repeats only a request it had not begun to
/// send. Anything else may have acted at the target and is never sent twice.
pub async fn execute(
    client: &reqwest::Client,
    options: &TargetHTTPOptions,
    request: reqwest::Request,
) -> reqwest::Result<reqwest::Response> {
    let again = (matches!(*request.method(), Method::GET | Method::HEAD)
        && request.body().is_none())
    .then(|| request.try_clone())
    .flatten();

    let (result, opened) = OPENED_CONNECTION
        .scope(Cell::new(false), async {
            let result = client.execute(request).await;
            (result, OPENED_CONNECTION.with(Cell::get))
        })
        .await;

    let error = match result {
        Ok(response) => return Ok(response),
        Err(error) => error,
    };
    let Some(again) = again.filter(|_| !opened && connection_broke(&error)) else {
        return Err(error);
    };
    // The pool may hold more connections that the target has closed.
    let unpooled = match client_builder(options)
        .and_then(|builder| Ok(builder.pool_max_idle_per_host(0).build()?))
    {
        Ok(client) => client,
        Err(build_error) => {
            warn!(error = %build_error, "Could not build a client to send the request again");
            return Err(error);
        }
    };
    debug!("The target closed a reused connection, sending the request again on a new one");
    unpooled.execute(again).await
}

/// Whether the connection was closed or reset before the answer came.
fn connection_broke(error: &reqwest::Error) -> bool {
    std::iter::successors(error.source(), |&error| error.source()).any(|error| {
        error
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
            || error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::BrokenPipe
                        | ErrorKind::UnexpectedEof
                )
            })
    })
}

pub fn build_client(options: &TargetHTTPOptions) -> Result<reqwest::Client> {
    client_builder(options)?
        .build()
        .context("Could not build HTTP target client")
}

fn client_builder(options: &TargetHTTPOptions) -> Result<reqwest::ClientBuilder> {
    let tls_mode = options.tls.mode;
    let may_follow = client_may_follow(options);
    let mut client = http_client_builder(
        !options.tls.verify,
        options.tls.crypto_level,
        UnencryptedHttp::Refuse,
    )
    .context("Could not set up TLS for the HTTP target client")?
    .gzip(false) // do not decode
    .connection_verbose(true)
    .pool_idle_timeout(HTTP_CLIENT_POOL_IDLE_TIMEOUT)
    .pool_max_idle_per_host(HTTP_CLIENT_POOL_MAX_IDLE_PER_HOST)
    .connector_layer(NoteConnectLayer)
    .redirect(Policy::custom(move |attempt| {
        if may_follow && follows_redirect(tls_mode, attempt.previous(), attempt.url()) {
            tracing::debug!("Following HTTP->HTTPS redirect");
            attempt.follow()
        } else {
            attempt.stop()
        }
    }));

    if options.tls.mode == TlsMode::Required {
        client = client.https_only(true);
    }

    if let Some(path) = &options.unix_socket {
        #[cfg(unix)]
        {
            client = client.unix_socket(std::path::PathBuf::from(path));
        }
        #[cfg(not(unix))]
        {
            anyhow::bail!("Unix socket {path} is not supported on this platform");
        }
    }

    Ok(client)
}

/// Whether the client may follow a redirect of this target itself. Not with a
/// `path_allowlist`, which the address in the redirect was not checked
/// against, nor with a `signed_statement`, which was made for the address as
/// the browser asked for it.
pub const fn client_may_follow(options: &TargetHTTPOptions) -> bool {
    options.path_allowlist.is_none() && !options.signed_statement
}

/// Only follow simple HTTP->HTTPS redirects on the same origin to prevent SSRF
fn follows_redirect(tls_mode: TlsMode, previous: &[Url], next: &Url) -> bool {
    let [origin] = previous else {
        return false;
    };
    tls_mode == TlsMode::Preferred
        && origin.scheme() == "http"
        && next.scheme() == "https"
        && origin.host() == next.host()
        && origin.port() == next.port()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use futures::future::join_all;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Barrier;

    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    /// reqwest only takes a finished TLS config built with its own rustls
    /// version, and reports a mismatch when the client is built
    #[test]
    fn a_post_quantum_only_target_gets_a_client() {
        for verify in [true, false] {
            let options: TargetHTTPOptions = serde_json::from_value(serde_json::json!({
                "url": "https://app",
                "tls": {"verify": verify, "crypto_level": "post_quantum_only"},
            }))
            .unwrap();
            build_client(&options).unwrap();
        }
    }

    /// How many clients the cache builds for one target whose options are, in
    /// order, `options`.
    async fn builds(options: &[TargetHTTPOptions]) -> usize {
        let cache = HttpClientCache::new(Duration::MAX);
        let built = AtomicUsize::new(0);
        for options in options {
            cache
                .get_or_build(&"target".to_owned(), options, || async {
                    built.fetch_add(1, Ordering::SeqCst);
                    build_client(options)
                })
                .await
                .unwrap();
        }
        built.load(Ordering::SeqCst)
    }

    fn options(url: &str) -> TargetHTTPOptions {
        serde_json::from_value(serde_json::json!({ "url": url })).unwrap()
    }

    #[tokio::test]
    async fn reuses_client_for_unchanged_target() {
        let options = options("https://example.com");
        assert_eq!(builds(&[options.clone(), options]).await, 1);
    }

    #[tokio::test]
    async fn rebuilds_client_when_target_configuration_changes() {
        let options = [
            options("https://example.com"),
            options("https://example.org"),
        ];
        assert_eq!(builds(&options).await, 2);
    }

    /// A client built for one socket never serves another.
    #[tokio::test]
    async fn rebuilds_client_when_unix_socket_changes() {
        let with_socket = |path: Option<&str>| TargetHTTPOptions {
            unix_socket: path.map(str::to_owned),
            ..options("http://app.local")
        };
        let options = [
            with_socket(None),
            with_socket(Some("/run/a/app.sock")),
            with_socket(Some("/run/a/app.sock")),
            with_socket(Some("/run/b/app.sock")),
        ];
        assert_eq!(builds(&options).await, 3);
    }

    #[test]
    fn follows_only_same_host_https_upgrade_on_first_hop() {
        let origin = url("http://app:9000/x");
        let follow =
            |next: &str| follows_redirect(TlsMode::Preferred, &[origin.clone()], &url(next));

        assert!(follow("https://app:9000/x"));
        assert!(!follow("https://app/x"));
        assert!(!follow("https://attacker:9443/steal"));
        assert!(!follow("http://app:9000/x"));
        assert!(follows_redirect(
            TlsMode::Preferred,
            &[url("http://app/x")],
            &url("https://app/x")
        ));

        let chain = [origin.clone(), url("https://app/x")];
        assert!(!follows_redirect(
            TlsMode::Preferred,
            &chain,
            &url("https://app/y")
        ));

        assert!(!follows_redirect(
            TlsMode::Required,
            &[origin.clone()],
            &url("https://app/x")
        ));
        assert!(!follows_redirect(
            TlsMode::Disabled,
            &[origin],
            &url("https://app/x")
        ));
    }

    /// When the target closes a connection that has carried one request.
    #[derive(Clone, Copy)]
    enum Closes {
        /// With the next request unread, as a server does that wakes after its
        /// idle time ran out: the client sees a reset.
        BeforeReading,
        /// After it read the next request: the client sees the end.
        AfterReading,
    }

    /// One request, head and body, or `None` at the end of the connection.
    async fn read_request(stream: &mut TcpStream) -> Option<String> {
        let mut request = Vec::new();
        loop {
            let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let whole = match head.split_once("content-length: ") {
                    Some((_, rest)) => {
                        body.len() >= rest.lines().next().unwrap().parse::<usize>().unwrap()
                    }
                    None => !head.contains("transfer-encoding") || body.ends_with("0\r\n\r\n"),
                };
                if whole {
                    return Some(head.lines().next().unwrap().to_owned());
                }
            }
            if stream.read_buf(&mut request).await.ok()? == 0 {
                return None;
            }
        }
    }

    /// A target that answers one request on each connection, then closes it as
    /// `closes` says when the next one comes. It answers the first `together`
    /// connections only once all of them are open. Gives its address and the
    /// request lines it read, in lower case.
    async fn closing_target(closes: Closes, together: usize) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            let barrier = Arc::new(Barrier::new(together));
            for connection in 0.. {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (log, barrier) = (log.clone(), barrier.clone());
                tokio::spawn(async move {
                    let Some(line) = read_request(&mut stream).await else {
                        return;
                    };
                    log.lock().unwrap().push(line);
                    if connection < together {
                        barrier.wait().await;
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\npage")
                        .await;
                    match closes {
                        Closes::BeforeReading => {
                            let _ = stream.readable().await;
                        }
                        Closes::AfterReading => {
                            if let Some(line) = read_request(&mut stream).await {
                                log.lock().unwrap().push(line);
                            }
                        }
                    }
                });
            }
        });
        (url, seen)
    }

    /// Opens `count` connections to the target at once and leaves them idle.
    async fn leave_idle(client: &reqwest::Client, url: &str, count: usize) {
        join_all((0..count).map(|_| async {
            let response = client.get(format!("{url}/first")).send().await.unwrap();
            assert_eq!(response.text().await.unwrap(), "page");
        }))
        .await;
        // The connection goes back to the pool in the background.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    #[tokio::test]
    async fn a_get_or_head_goes_out_again_when_a_reused_connection_was_closed() {
        for closes in [Closes::BeforeReading, Closes::AfterReading] {
            for method in [Method::GET, Method::HEAD] {
                // More than one closed connection: the second try takes none of
                // them.
                let (url, seen) = closing_target(closes, 3).await;
                let options = options(&url);
                let client = build_client(&options).unwrap();
                leave_idle(&client, &url, 3).await;

                let request = client.request(method.clone(), format!("{url}/second"));
                let response = execute(&client, &options, request.build().unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);

                let line = format!("{method} /second http/1.1").to_ascii_lowercase();
                let times = seen.lock().unwrap().iter().filter(|l| **l == line).count();
                let expected = match closes {
                    Closes::BeforeReading => 1,
                    Closes::AfterReading => 2,
                };
                assert_eq!(times, expected, "{method}");
            }
        }
    }

    /// The target may have acted on it before the connection closed.
    #[tokio::test]
    async fn a_request_that_may_have_acted_is_not_sent_twice() {
        let (url, seen) = closing_target(Closes::AfterReading, 1).await;
        let options = options(&url);
        let client = build_client(&options).unwrap();
        for request in [
            client.post(format!("{url}/second")),
            client.post(format!("{url}/second")).body("x"),
            client.delete(format!("{url}/second")),
            client.get(format!("{url}/second")).body("x"),
        ] {
            seen.lock().unwrap().clear();
            leave_idle(&client, &url, 1).await;
            let error = execute(&client, &options, request.build().unwrap())
                .await
                .unwrap_err();
            assert!(connection_broke(&error), "{error:?}");
            // The one that opened the connection, and this one.
            assert_eq!(seen.lock().unwrap().len(), 2);
        }
    }

    /// A target that breaks a new connection did not close it as idle.
    #[tokio::test]
    async fn a_request_on_a_new_connection_is_not_sent_twice() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(AtomicUsize::new(0));
        let count = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                read_request(&mut stream).await;
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let options = options(&url);
        let client = build_client(&options).unwrap();
        let error = execute(&client, &options, client.get(&url).build().unwrap())
            .await
            .unwrap_err();
        assert!(connection_broke(&error), "{error:?}");
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    /// A request that is never sent twice gets through too, on a connection idle
    /// for less than the 5 s after which common servers close theirs.
    #[tokio::test]
    async fn a_connection_idle_for_too_long_is_not_reused() {
        let (url, seen) = closing_target(Closes::AfterReading, 1).await;
        let options = options(&url);
        let client = build_client(&options).unwrap();
        leave_idle(&client, &url, 1).await;
        tokio::time::sleep(Duration::from_millis(4500)).await;

        let request = client.post(format!("{url}/second")).body("x");
        let response = execute(&client, &options, request.build().unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
}
