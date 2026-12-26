use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use poem::http::{Method, StatusCode, Uri};
use poem::web::RemoteAddr;
use poem::{Addr, Request};
use tracing::*;
use url::form_urlencoded;
use warpgate_common::UserSessionId;
use warpgate_core::Services;

use crate::request::trusted_client_ip;

pub(crate) fn remote_socket_addr(remote_addr: &RemoteAddr) -> Option<SocketAddr> {
    match remote_addr {
        // An acceptor that learned something during the TLS handshake carries
        // it after the socket address (see `mtls_acceptor::annotate_remote_addr`)
        RemoteAddr(Addr::Custom(_, value)) => value
            .split('|')
            .next()
            .and_then(|addr| addr.to_socket_addrs().ok())
            .and_then(|mut addrs| addrs.next()),
        other => other.as_socket_addr().copied(),
    }
}

/// The peer IP of the connection itself, ignoring any forwarding headers.
pub fn raw_remote_ip(req: &Request) -> Option<String> {
    remote_socket_addr(req.remote_addr()).map(|x| x.ip().to_string())
}

pub async fn get_client_ip(req: &Request, services: &Services) -> Option<String> {
    let client_ip_header = services
        .config
        .lock()
        .await
        .store
        .http
        .client_ip_header
        .clone();

    trusted_client_ip(req, raw_remote_ip(req), client_ip_header.as_deref())
}

pub async fn get_client_ip_addr(req: &Request, services: &Services) -> Option<IpAddr> {
    get_client_ip(req, services)
        .await
        .and_then(|ip| ip.parse().ok())
}

/// The port of a client behind a proxy or a forwarding node is unknown and
/// recorded as 0
fn client_socket_addr(ip: IpAddr, peer: Option<SocketAddr>) -> SocketAddr {
    peer.filter(|peer| peer.ip() == ip)
        .unwrap_or_else(|| SocketAddr::new(ip, 0))
}

/// The client's address, honoring forwarding headers
pub async fn get_client_socket_addr(req: &Request, services: &Services) -> Option<SocketAddr> {
    let ip = get_client_ip_addr(req, services).await?;
    Some(client_socket_addr(
        ip,
        remote_socket_addr(req.remote_addr()),
    ))
}

/// A `None` session or username is left out of the span
pub async fn span_for_request(
    req: &Request,
    services: &Services,
    session: Option<UserSessionId>,
    username: Option<&str>,
) -> Span {
    let client_ip = get_client_ip(req, services)
        .await
        .unwrap_or_else(|| "<unknown>".into());

    info_span!(
        "HTTP",
        session = session.map(field::display),
        session_username = username.map(field::display),
        %client_ip
    )
}

const REDACTED: &str = "redacted";

/// The longest query key logged as a name.
const MAX_LOGGED_KEY_LEN: usize = 40;

/// Whether a decoded query key reads as a parameter name, and so can be
/// logged. Anything else may be the credential itself, or text that could
/// forge or garble a log line.
fn is_loggable_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_LOGGED_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-[]".contains(&b))
}

/// The key of one query pair, decoded, when it can be logged; `None` when
/// the pair may be a credential on its own and is replaced whole. That is a
/// pair with no `=`, one whose value is empty or starts with `=` (a token with
/// its base64 padding), and one whose key does not read as a name.
fn loggable_key(pair: &str) -> Option<String> {
    let (raw_key, value) = pair.split_once('=')?;
    loggable_key_of(raw_key, value)
}

/// The rule of [`loggable_key`] for a pair already split.
fn loggable_key_of(raw_key: &str, value: &str) -> Option<String> {
    if value.is_empty() || value.starts_with('=') {
        return None;
    }
    let (key, _) = form_urlencoded::parse(raw_key.as_bytes()).next()?;
    is_loggable_key(&key).then(|| key.into_owned())
}

/// Splits a path segment at its first `=`, plain or percent-encoded (`%3D`),
/// also when encoded more than once (`%253D`).
fn split_at_equals(segment: &str) -> Option<(&str, &str)> {
    segment.char_indices().find_map(|(at, c)| {
        let rest = &segment[at..];
        let after = match c {
            '=' => &rest[1..],
            '%' => {
                let mut code = &rest[1..];
                while let Some(inner) = code.strip_prefix("25") {
                    code = inner;
                }
                code.strip_prefix("3D")
                    .or_else(|| code.strip_prefix("3d"))?
            }
            _ => return None,
        };
        Some((&segment[..at], after))
    })
}

/// Whether what follows `segments` is a stored secret's name as an application
/// takes it: they end in `secrets`. Somebody may have typed the value there, and
/// a bare value looks like a name. The Kubernetes API (`/api/v1/.../secrets/x`)
/// is left out: a wrong name there is an ordinary request, and its log needs it.
fn ends_in_secrets(segments: &[&str]) -> bool {
    segments.last() == Some(&"secrets") && !segments.windows(2).any(|two| two == ["api", "v1"])
}

/// Appends `path` for logs. What follows a `secrets` segment is replaced whole
/// (see [`ends_in_secrets`]): `/api/vms/a/secrets/KEY/rotate` is logged as
/// `/api/vms/a/secrets/redacted`. Elsewhere, a segment that reads `name=value` is a value typed
/// where an application expects a name, so its value is replaced as a query
/// value is. The value may hold a `/` of its own, so what follows is replaced
/// too: `/names/KEY=a/b` is logged as `/names/KEY=redacted/redacted`.
fn push_redacted_path(out: &mut String, path: &str) {
    let mut start = 0;
    let mut before = Vec::new();
    for segment in path.split('/') {
        let end = start + segment.len();
        if ends_in_secrets(&before) && start < path.len() {
            out.push_str(&path[..start]);
            out.push_str(REDACTED);
            return;
        }
        before.push(segment);
        if let Some((raw_key, value)) = split_at_equals(segment) {
            out.push_str(&path[..start]);
            if let Some(key) = loggable_key_of(raw_key, value) {
                out.push_str(&key);
                out.push('=');
            }
            out.push_str(REDACTED);
            if end < path.len() {
                out.push('/');
                out.push_str(REDACTED);
            }
            return;
        }
        start = end + 1;
    }
    out.push_str(path);
}

/// A path, or one segment of it, for logs: as it came in, except for a
/// `name=value` in it (see [`push_redacted_path`]). For what is logged without
/// going through [`redacted_uri`].
pub fn redacted_path(path: &str) -> String {
    let mut out = String::new();
    push_redacted_path(&mut out, path);
    out
}

/// An address for logs, whether a request target or an upstream URL. Query
/// values are credentials as often as not (a ticket, an application's own
/// access token), so every value is replaced by `redacted` and only the keys
/// are kept: `/app?a=1&b=2` is logged as `/app?a=redacted&b=redacted`. A pair
/// that may be a credential on its own is replaced whole (see
/// [`loggable_key`]). Userinfo (`https://user:password@host/`) and a fragment
/// are never logged. Scheme, host and path are logged as they came in, except
/// for a `name=value` in the path and what follows `/secrets/` (see
/// [`push_redacted_path`]).
pub fn redacted_uri(uri: &Uri) -> String {
    let mut out = String::new();
    if let Some(scheme) = uri.scheme_str() {
        out.push_str(scheme);
        out.push_str("://");
    }
    if let Some(authority) = uri.authority() {
        let authority = authority.as_str();
        out.push_str(
            authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host),
        );
    }
    let path = uri.path();
    push_redacted_path(&mut out, path.split('#').next().unwrap_or_default());
    if path.contains('#') {
        return out;
    }
    let query = uri
        .query()
        .map(|query| query.split('#').next().unwrap_or_default())
        .filter(|query| !query.is_empty());
    if let Some(query) = query {
        let pairs = query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                loggable_key(pair)
                    .map_or_else(|| REDACTED.to_owned(), |key| format!("{key}={REDACTED}"))
            })
            .collect::<Vec<_>>();
        out.push('?');
        out.push_str(&pairs.join("&"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_token_value_is_redacted() {
        let uri: Uri = "/@warpgate/handoff?warpgate-handoff=s3cret"
            .parse()
            .unwrap();
        assert_eq!(
            redacted_uri(&uri),
            "/@warpgate/handoff?warpgate-handoff=redacted"
        );
    }

    /// The handoff challenge is redacted on the control plane's handoff
    /// start, and inside a `next` that returns there (the login page's and
    /// the SSO start's), as are a ticket and a handoff token in a `next`.
    /// Every query value is redacted, so a `next` is replaced whole.
    #[test]
    fn handoff_challenge_is_redacted_where_it_travels() {
        for (uri, expected) in [
            (
                "/@warpgate/handoff/start?challenge=s3cret",
                "/@warpgate/handoff/start?challenge=redacted",
            ),
            (
                "/@warpgate/api/sso/providers/x/start?next=%2F%40warpgate%2Fhandoff%2Fstart%3Fchallenge%3Ds3cret",
                "/@warpgate/api/sso/providers/x/start?next=redacted",
            ),
            (
                "/@warpgate/api/sso/providers/x/start?next=%2Fapp%3Fwarpgate-ticket%3Ds3cret%26a%3D1",
                "/@warpgate/api/sso/providers/x/start?next=redacted",
            ),
            (
                "/@warpgate/api/auth/state?next=%2Fx%3Fwarpgate-handoff%3Ds3cret",
                "/@warpgate/api/auth/state?next=redacted",
            ),
        ] {
            let parsed: Uri = uri.parse().unwrap();
            let logged = redacted_uri(&parsed);
            assert!(!logged.contains("s3cret"), "{uri}");
            assert_eq!(logged, expected, "{uri}");
        }
        // Elsewhere `challenge` is an application's own parameter, and its
        // value is redacted like any other.
        for (uri, expected) in [
            ("/app?challenge=1", "/app?challenge=redacted"),
            ("/app?next=%2Fapp%3Fchallenge%3D1", "/app?next=redacted"),
        ] {
            let parsed: Uri = uri.parse().unwrap();
            assert_eq!(redacted_uri(&parsed), expected, "{uri}");
        }
    }

    /// A value typed where an application expects a name stays out of the log,
    /// however its `=` is encoded and whatever characters it holds.
    #[test]
    fn a_value_in_the_path_is_redacted() {
        for (uri, expected) in [
            (
                "/api/vms/a/names/API_KEY=s3cret",
                "/api/vms/a/names/API_KEY=redacted",
            ),
            ("/names/API_KEY%3Ds3cret", "/names/API_KEY=redacted"),
            (
                "/names/API_KEY%3ds3cret?a=1",
                "/names/API_KEY=redacted?a=redacted",
            ),
            ("/names/API_KEY%253Ds3cret", "/names/API_KEY=redacted"),
            ("/names/API_KEY%25253ds3cret", "/names/API_KEY=redacted"),
            // the value holds a `=` or a `/` of its own
            ("/names/K=s3cret=s3cret", "/names/K=redacted"),
            ("/names/K=s3cret/s3cret/x", "/names/K=redacted/redacted"),
            ("/names/K%3Ds3cret%2Fs3cret", "/names/K=redacted"),
            // the part before the `=` does not read as a name, or may be a
            // credential with its padding: the segment is replaced whole
            ("/names/K%20=%20s3cret", "/names/redacted"),
            ("/names/x%2Fs3cret=1", "/names/redacted"),
            ("/app;sid=s3cret/x", "/redacted/redacted"),
            ("/verify/s3cret=", "/verify/redacted"),
            ("/verify/s3cret==", "/verify/redacted"),
            (
                "https://up.example:8443/K=s3cret",
                "https://up.example:8443/K=redacted",
            ),
        ] {
            let logged = redacted_uri(&uri.parse().unwrap());
            assert!(!logged.contains("s3cret"), "{uri} logged as {logged}");
            assert_eq!(logged, expected, "{uri}");
        }
    }

    /// What is typed as a secret's name may be its value, with or without a
    /// `=`: nothing after `/secrets/` is logged, except in the Kubernetes API.
    #[test]
    fn what_follows_secrets_in_the_path_is_redacted() {
        for (uri, expected) in [
            ("/api/vms/a/secrets/S3CRET", "/api/vms/a/secrets/redacted"),
            (
                "/api/users/bob/secrets/S3CRET/rotate?a=1",
                "/api/users/bob/secrets/redacted?a=redacted",
            ),
            (
                "/api/vms/v1/secrets/K%3DS3CRET/S3CRET",
                "/api/vms/v1/secrets/redacted",
            ),
            (
                "https://up.example:8443/secrets//S3CRET",
                "https://up.example:8443/secrets/redacted",
            ),
        ] {
            let logged = redacted_uri(&uri.parse().unwrap());
            assert!(!logged.contains("S3CRET"), "{uri} logged as {logged}");
            assert_eq!(logged, expected, "{uri}");
        }
        for uri in [
            "/api/vms/a/secrets",
            "/api/vms/a/secrets/",
            "/api/vms/a/exec-with-secrets/x",
            "/api/v1/namespaces/n/secrets/name",
            "/target/api/v1/namespaces/n/secrets/name",
        ] {
            assert_eq!(redacted_uri(&uri.parse().unwrap()), uri);
        }
        assert_eq!(
            redacted_uri(&"/api/v1/namespaces/n/secrets/K=v".parse().unwrap()),
            "/api/v1/namespaces/n/secrets/K=redacted"
        );
    }

    #[test]
    fn a_value_in_a_path_alone_is_redacted() {
        for (path, expected) in [
            ("/pods/KEY=s3cret/exec", "/pods/KEY=redacted/redacted"),
            ("KEY=s3cret", "KEY=redacted"),
            ("KEY%3Ds3cret", "KEY=redacted"),
            ("web-0", "web-0"),
        ] {
            assert_eq!(redacted_path(path), expected, "{path}");
        }
    }

    #[test]
    fn a_path_without_a_value_is_logged_as_it_came_in() {
        for uri in ["/", "/a//b/", "/a%20b/%C3%A9/%25/%253", "/x/3D/%2F", "*"] {
            assert_eq!(redacted_uri(&uri.parse().unwrap()), uri);
            assert_eq!(redacted_path(uri), uri);
        }
    }

    #[test]
    fn ticket_query_value_is_redacted() {
        let uri: Uri = "/app/x?a=1&warpgate-ticket=s3cret&b=2".parse().unwrap();
        assert_eq!(
            redacted_uri(&uri),
            "/app/x?a=redacted&warpgate-ticket=redacted&b=redacted"
        );
        let plain: Uri = "/app/x?a=1".parse().unwrap();
        assert_eq!(redacted_uri(&plain), "/app/x?a=redacted");
    }

    #[test]
    fn extracts_socket_addr_from_plain_and_annotated_remote_addr() {
        let socket: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        assert_eq!(
            remote_socket_addr(&RemoteAddr(Addr::SocketAddr(socket))),
            Some(socket)
        );
        assert_eq!(
            remote_socket_addr(&RemoteAddr(Addr::Custom(
                "tls",
                "203.0.113.10:54321|foo".into(),
            ))),
            Some(socket)
        );
    }

    #[test]
    fn client_socket_addr_keeps_the_port_only_of_a_direct_client() {
        let peer: SocketAddr = "10.0.0.1:54321".parse().unwrap();
        let forwarded: IpAddr = "203.0.113.10".parse().unwrap();

        assert_eq!(client_socket_addr(peer.ip(), Some(peer)), peer);
        assert_eq!(
            client_socket_addr(forwarded, Some(peer)),
            SocketAddr::new(forwarded, 0)
        );
        assert_eq!(
            client_socket_addr(forwarded, None),
            SocketAddr::new(forwarded, 0)
        );
    }
}

/// An upstream address for logs: [`redacted_uri`], which leaves out the
/// userinfo a target's URL can carry.
pub fn upstream_uri_for_log(uri: &Uri) -> String {
    redacted_uri(uri)
}

pub fn log_request_result(method: &Method, url: &Uri, client_ip: Option<&str>, status: StatusCode) {
    let url = redacted_uri(url);
    let client_ip = client_ip.unwrap_or("<unknown>");
    if status.is_server_error() || status.is_client_error() {
        warn!(%method, %url, %status, %client_ip, "Request failed");
    } else {
        info!(%method, %url, %status, %client_ip, "Request");
    }
}

pub fn log_request_error(method: &Method, url: &Uri, client_ip: Option<&str>, error: &poem::Error) {
    let status = error.status();
    if !status.is_client_error() && !status.is_server_error() {
        log_request_result(method, url, client_ip, status);
        return;
    }
    let url = redacted_uri(url);
    let client_ip = client_ip.unwrap_or("<unknown>");
    error!(%method, %url, ?error, %client_ip, "Request failed");
}

#[cfg(test)]
mod log_line_tests {
    use poem::http::{Method, StatusCode, Uri};

    use super::{log_request_error, log_request_result, redacted_uri, upstream_uri_for_log};
    use crate::test_log::logged;

    /// A made-up userinfo secret, built from pieces so that no
    /// credential-shaped literal is in the source.
    const FAKE_USERINFO_SECRET: &str = concat!("not", "-a-", "real-", "secret");

    const TICKET: &str = "s3cr3t-ticket-value";

    /// A request carrying a ticket in its query is logged with the ticket's
    /// value redacted, whether it succeeded, failed or errored. Each line is
    /// checked to contain the redacted address, so an empty or missing line
    /// cannot pass.
    #[test]
    fn a_logged_request_never_contains_the_ticket() {
        let uri: Uri = format!("/app?a=1&warpgate-ticket={TICKET}")
            .parse()
            .unwrap();
        let mut lines = Vec::new();
        for status in [StatusCode::OK, StatusCode::NOT_FOUND] {
            lines.push(logged(|| {
                log_request_result(&Method::GET, &uri, Some("192.0.2.1"), status);
            }));
        }
        for status in [StatusCode::FOUND, StatusCode::INTERNAL_SERVER_ERROR] {
            let error = poem::Error::from_status(status);
            lines.push(logged(|| {
                log_request_error(&Method::GET, &uri, None, &error);
            }));
        }
        for line in lines {
            assert!(
                line.contains("/app?a=redacted&warpgate-ticket=redacted"),
                "{line}"
            );
            assert!(!line.contains(TICKET), "{line}");
        }
    }

    /// A logged address never contains a ticket's value, wherever the
    /// parameter sits, however its key is encoded and however often it
    /// appears, and still shows that a ticket was presented.
    #[test]
    fn a_logged_uri_never_contains_the_ticket() {
        for uri in [
            format!("/?warpgate-ticket={TICKET}"),
            format!("/app?a=1&warpgate-ticket={TICKET}&b=two%20words"),
            format!("https://app.example:8443/x?warpgate%2Dticket={TICKET}"),
            format!("/?warpgate-ticket={TICKET}&warpgate-ticket={TICKET}"),
        ] {
            let parsed: Uri = uri.parse().unwrap();
            let logged = redacted_uri(&parsed);
            assert!(!logged.contains(TICKET), "{uri} logged as {logged}");
            assert!(
                logged.contains("warpgate-ticket=redacted"),
                "{uri} logged as {logged}"
            );
        }
    }

    /// Every query value is a possible credential, not only a ticket's: the
    /// keys are logged, the values never are.
    #[test]
    fn a_logged_uri_has_no_query_value() {
        for (uri, expected) in [
            ("/app?a=1&b=two%20words", "/app?a=redacted&b=redacted"),
            ("/ws?access_token=s3cr3t", "/ws?access_token=redacted"),
            // a key with an empty value may be a token with one `=` of
            // padding: it is replaced whole. The same key repeated is kept.
            ("/app?a=&b=", "/app?redacted&redacted"),
            (
                "/app?k=one&k=two&k=three",
                "/app?k=redacted&k=redacted&k=redacted",
            ),
            // percent-encoded keys are logged decoded, values never
            ("/app?a%2Db=w", "/app?a-b=redacted"),
            // a pair with no `=` may be a bare token: it is replaced whole
            ("/app?eyJhIjoxfQ&flag", "/app?redacted&redacted"),
            ("/app?eyJhIjoxfQ==&a=1", "/app?redacted&a=redacted"),
            // scheme, host and path are kept
            (
                "https://app.example:8443/a/b?t=s3cr3t",
                "https://app.example:8443/a/b?t=redacted",
            ),
            ("/a/b/", "/a/b/"),
        ] {
            let parsed: Uri = uri.parse().unwrap();
            assert_eq!(redacted_uri(&parsed), expected, "{uri}");
        }
    }

    /// A query key is logged only when it reads as a name. Anything else may
    /// be the credential itself (a bare token, a token with base64 padding or
    /// a signature after it), or is text that could forge a log line, so the
    /// whole pair is replaced.
    #[test]
    fn a_query_pair_whose_key_is_not_a_name_is_replaced_whole() {
        for (uri, expected) in [
            // a bare token with one `=` of padding
            ("/app?c2VjcmV0LXRva2VuLWFiY2RlZmc=", "/app?redacted"),
            (
                "/app?c2VjcmV0LXRva2VuLWFiY2RlZmc=&a=1",
                "/app?redacted&a=redacted",
            ),
            // a token, then a parameter after `;`
            ("/app?c2VjcmV0LXRva2Vu;v=2", "/app?redacted"),
            ("/app?a=1;tok=c2VjcmV0", "/app?a=redacted"),
            // padding, then a signature
            ("/app?eyJhbGciOiJIUzI1NiJ9==.c2lnbmF0dXJl", "/app?redacted"),
            // empty pairs are dropped
            ("/app?a=1&&b=2", "/app?a=redacted&b=redacted"),
            // an encoded `&` or `=` in a key
            ("/app?a%26c2VjcmV0=1", "/app?redacted"),
            ("/app?c2VjcmV0%3Dx=1", "/app?redacted"),
            // control characters in a key
            ("/app?a%0Afake%3Dline=1", "/app?redacted"),
            ("/app?a%1B%5B31m=1", "/app?redacted"),
            // a key that is not UTF-8
            ("/app?%FF%FE=1", "/app?redacted"),
            // a space is not part of a name
            ("/app?our%20key=v", "/app?redacted"),
            // 41 characters is too long for a name; 40 is not
            (
                "/app?aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=1",
                "/app?redacted",
            ),
            (
                "/app?aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=1",
                "/app?aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=redacted",
            ),
            // the punctuation names use is kept
            (
                "/app?ids%5B%5D=1&a.b_c-d=2",
                "/app?ids[]=redacted&a.b_c-d=redacted",
            ),
        ] {
            let parsed: Uri = uri.parse().unwrap();
            assert_eq!(redacted_uri(&parsed), expected, "{uri}");
        }
    }

    /// Userinfo never reaches a logged address, in any request-target form
    /// that carries an authority; the other forms are logged as they are.
    #[test]
    fn a_logged_uri_never_contains_userinfo() {
        for (uri, expected) in [
            (
                format!("http://user:{FAKE_USERINFO_SECRET}@app.example/x?a=1"),
                "http://app.example/x?a=redacted",
            ),
            (
                format!("user:{FAKE_USERINFO_SECRET}@app.example:443"),
                "app.example:443",
            ),
            ("app.example:443".to_owned(), "app.example:443"),
            ("*".to_owned(), "*"),
        ] {
            let parsed: Uri = uri.parse().unwrap();
            let logged = redacted_uri(&parsed);
            assert!(
                !logged.contains(FAKE_USERINFO_SECRET),
                "{uri} logged as {logged}"
            );
            assert_eq!(logged, expected, "{uri}");
        }
    }

    /// An absolute-form request target is logged without its userinfo.
    #[test]
    fn a_logged_request_never_contains_userinfo() {
        let uri: Uri = format!("http://user:{FAKE_USERINFO_SECRET}@app.example/x?a=1")
            .parse()
            .unwrap();
        let line = logged(|| {
            log_request_result(&Method::GET, &uri, None, StatusCode::OK);
        });
        assert!(line.contains("http://app.example/x?a=redacted"), "{line}");
        assert!(!line.contains(FAKE_USERINFO_SECRET), "{line}");
    }

    /// A fragment is never logged, whether `http::Uri` keeps it in the path
    /// or in the query.
    #[test]
    fn a_logged_uri_has_no_fragment() {
        for uri in [
            "/app?a=1#frag=secret",
            "/app#frag=secret",
            "/app?#frag=secret",
        ] {
            let parsed: Uri = uri.parse().unwrap();
            let logged = redacted_uri(&parsed);
            assert!(!logged.contains("frag"), "{uri} logged as {logged}");
            assert!(!logged.contains("secret"), "{uri} logged as {logged}");
            assert!(!logged.contains('#'), "{uri} logged as {logged}");
        }
    }

    /// A target URL's credentials never reach a logged upstream address; the
    /// scheme, host, port, path and query do.
    #[test]
    fn a_logged_upstream_uri_never_contains_the_password() {
        for (uri, expected) in [
            (
                format!("https://user:{FAKE_USERINFO_SECRET}@app.example:8443/x?a=1"),
                "https://app.example:8443/x?a=redacted".to_owned(),
            ),
            (
                format!("http://{FAKE_USERINFO_SECRET}@app.example/"),
                "http://app.example/".to_owned(),
            ),
            (
                format!("wss://user:{FAKE_USERINFO_SECRET}@app.example/socket"),
                "wss://app.example/socket".to_owned(),
            ),
            (
                format!("https://us%40er:{FAKE_USERINFO_SECRET}@app.example/"),
                "https://app.example/".to_owned(),
            ),
        ] {
            let parsed: Uri = uri.parse().unwrap();
            let logged = upstream_uri_for_log(&parsed);
            assert!(
                !logged.contains(FAKE_USERINFO_SECRET),
                "{uri} logged as {logged}"
            );
            assert_eq!(logged, expected, "{uri}");
        }
    }

    /// An upstream address without userinfo is logged as it is, ticket
    /// redaction included.
    #[test]
    fn an_upstream_uri_without_userinfo_is_logged_as_redacted_uri() {
        for uri in [
            "https://app.example:8443/x?a=1",
            "http://127.0.0.1/",
            "https://app.example/?warpgate-ticket=s3cr3t",
        ] {
            let parsed: Uri = uri.parse().unwrap();
            assert_eq!(upstream_uri_for_log(&parsed), redacted_uri(&parsed));
        }
    }
}
