use std::fmt::Write;
use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result};
use cookie::Cookie;
use data_encoding::BASE64;
use delegate::delegate;
use futures::{StreamExt, TryStreamExt};
use http::header::HeaderName;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderValue, Method, StatusCode, Uri};
use poem::session::Session;
use poem::web::websocket::WebSocket;
use poem::{Body, FromRequest, IntoResponse, Request, Response};
use tokio::sync::broadcast;
use tokio_tungstenite::{Connector, tungstenite};
use tracing::{Instrument, debug, error, warn};
use url::{Url, form_urlencoded};
use warpgate_common::helpers::logging::variant_name;
use warpgate_common::helpers::websocket::pump_websockets;
use warpgate_common::http_headers::{
    ForwardFilter, X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO,
};
use warpgate_common::{TargetHTTPOptions, TargetId, WarpgateError};
use warpgate_common_http::logging::{get_client_ip, log_request_result, upstream_uri_for_log};
use warpgate_common_http::ticket_query::without_ticket_query_param;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization, SessionKeepaliveGuard,
    UpstreamBody, WARPGATE_AUTH_SCHEME, buffer_response, passthrough_accept_encoding,
};
use warpgate_core::AdmittedTarget;
use warpgate_core::session_statement::{
    STATEMENT_HEADER, STATEMENT_TTL_SECS, StatementAuth, StatementClaims, new_jti, session_hash,
    sign_statement,
};
use warpgate_core::statement_keys::{ActiveStatementKey, active_statement_key};
use warpgate_tls::{TlsMode, configure_tls_connector};
use warpgate_web::lookup_built_file;

use crate::api::common::sign_out_scopes;
use crate::client_cache::{HttpClientCache, build_client, client_may_follow, execute};
use crate::common::{SessionExt, is_warpgate_cookie_name, session_cookie_base_host};
use crate::handoff::is_key_cookie_name;
use crate::public_target::is_public_session_authorization;
use crate::step_up::StepUpSessionExt;
use crate::unix_socket::{checked_unix_socket, connect_target_websocket};
use crate::viewer::ViewerLease;
use crate::websocket_limit::{CloseTooLarge, websocket_configs};

/// Injecting the embedded UI needs the whole page in memory. A larger page is
/// passed through unmodified.
const MAX_EMBED_PAGE_BYTES: usize = 2 * 1024 * 1024;

static X_WARPGATE_USERNAME: HeaderName = HeaderName::from_static("x-warpgate-username");
static X_WARPGATE_SIGN_OUT: HeaderName = HeaderName::from_static("x-warpgate-sign-out");
static X_WARPGATE_AUTHENTICATION_TYPE: HeaderName =
    HeaderName::from_static("x-warpgate-authentication-type");

/// The configured header by which a target can tell that a request came
/// through Warpgate ([`target_is_told_ticket_user`]).
const BACKEND_TOKEN_HEADER: &str = "x-cove-backend-token";

trait SomeResponse {
    fn status(&self) -> http::StatusCode;
    fn headers(&self) -> &http::HeaderMap;
}

impl SomeResponse for reqwest::Response {
    delegate! {
        to self {
            fn status(&self) -> http::StatusCode;
            fn headers(&self) -> &http::HeaderMap;
        }
    }
}

impl<B> SomeResponse for http::Response<B> {
    delegate! {
        to self {
            fn status(&self) -> http::StatusCode;
            fn headers(&self) -> &http::HeaderMap;
        }
    }
}

trait SomeRequestBuilder {
    fn header<K: Into<HeaderName>, V>(self, k: K, v: V) -> Self
    where
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>;

    /// Set a target-configured header, replacing values copied or generated earlier.
    fn set_header(self, k: HeaderName, v: HeaderValue) -> Self;
}

impl SomeRequestBuilder for reqwest::RequestBuilder {
    fn header<K: Into<HeaderName>, V>(self, k: K, v: V) -> Self
    where
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.header(k, v)
    }

    fn set_header(self, k: HeaderName, v: HeaderValue) -> Self {
        let mut headers = http::HeaderMap::new();
        headers.insert(k, v);
        self.headers(headers)
    }
}

impl SomeRequestBuilder for http::request::Builder {
    fn header<K: Into<HeaderName>, V>(self, k: K, v: V) -> Self
    where
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.header(k, v)
    }

    fn set_header(mut self, k: HeaderName, v: HeaderValue) -> Self {
        if let Some(headers) = self.headers_mut() {
            headers.insert(k, v);
        }
        self
    }
}

fn strip_warpgate_internal_query_params(pq: &PathAndQuery) -> Result<PathAndQuery> {
    let Some(query) = pq.query() else {
        return Ok(pq.clone());
    };
    // Keep the other segments verbatim: the query isn't necessarily form-encoded and
    // re-serialising it would rewrite bytes the upstream expects (e.g. `==` -> `=%3D`)
    let query = query
        .split('&')
        .filter(|segment| {
            !matches!(
                form_urlencoded::parse(segment.as_bytes()).next(),
                Some((key, _)) if key == "warpgate-target"
                    || key == crate::handoff::HANDOFF_RETRY_PARAM
                    || warpgate_common_http::ticket_query::is_credential_query_key(&key)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let path = pq.path();
    let rebuilt = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    Ok(PathAndQuery::from_str(&rebuilt)?)
}

fn construct_uri(req: &Request, options: &TargetHTTPOptions, websocket: bool) -> Result<Uri> {
    let target_uri = Uri::try_from(options.url.clone())?;
    let source_uri = req.uri().clone();

    let authority = target_uri
        .authority()
        .context("No authority in the URL")?
        .to_string();

    let authority: Authority = authority.try_into()?;
    let path_and_query = strip_warpgate_internal_query_params(
        source_uri.path_and_query().context("No path in the URL")?,
    )?;
    let mut uri = http::uri::Builder::new()
        .authority(authority)
        .path_and_query(path_and_query);

    let scheme = match options.tls.mode {
        TlsMode::Disabled => &Scheme::HTTP,
        TlsMode::Preferred => target_uri.scheme().context("No scheme in the URL")?,
        TlsMode::Required => &Scheme::HTTPS,
    };
    uri = uri.scheme(scheme.clone());

    #[allow(clippy::unwrap_used)]
    if websocket {
        uri = uri.scheme(
            Scheme::from_str(if scheme == &Scheme::from_str("http").unwrap() {
                "ws"
            } else {
                "wss"
            })
            .unwrap(),
        );
    }

    Ok(uri.build()?)
}

fn copy_client_response<R: SomeResponse>(
    client_response: &R,
    server_response: &mut poem::Response,
) {
    let mut headers = client_response.headers().clone();
    let filter = ForwardFilter::new(client_response.headers());
    for h in client_response.headers() {
        if !filter.allows(h.0)
            && let http::header::Entry::Occupied(e) = headers.entry(h.0)
        {
            e.remove_entry();
        }
    }
    // An upstream must not wipe Warpgate's own cookies and storage for the
    // whole origin. Stripped here only: the shared deny-list also serves the
    // cluster and Kubernetes paths.
    headers.remove(&CLEAR_SITE_DATA);
    server_response.headers_mut().extend(headers);
    // After `extend`, which replaces same-name headers.
    add_frame_protection(server_response.headers_mut());

    server_response.set_status(client_response.status());
}

static CLEAR_SITE_DATA: HeaderName = HeaderName::from_static("clear-site-data");
/// Appended to every proxied response as its own header, so it adds to an
/// upstream policy and never replaces it.
const PROXIED_FRAME_ANCESTORS_CSP: &str = "frame-ancestors 'self'";
/// Appended instead when the upstream sent `X-Frame-Options: DENY`: browsers
/// ignore `X-Frame-Options` once a CSP names `frame-ancestors`, so
/// [`PROXIED_FRAME_ANCESTORS_CSP`] would loosen a DENY to same-origin.
const PROXIED_FRAME_ANCESTORS_DENY_CSP: &str = "frame-ancestors 'none'";

/// Keeps a proxied page from being framed by another origin: appends a
/// `frame-ancestors` policy as a separate `Content-Security-Policy` header
/// (browsers enforce every policy, so the strictest wins) and sets
/// `X-Frame-Options`. An upstream `DENY` (in any value, including a
/// comma-joined one) keeps `DENY` and gets `frame-ancestors 'none'`;
/// otherwise both are same-origin.
fn add_frame_protection(headers: &mut http::HeaderMap) {
    let upstream_denies = headers
        .get_all(http::header::X_FRAME_OPTIONS)
        .iter()
        .any(|value| {
            String::from_utf8_lossy(value.as_bytes())
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("deny"))
        });
    let (csp, xfo) = if upstream_denies {
        (PROXIED_FRAME_ANCESTORS_DENY_CSP, "DENY")
    } else {
        (PROXIED_FRAME_ANCESTORS_CSP, "SAMEORIGIN")
    };
    headers.append(
        http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    headers.insert(http::header::X_FRAME_OPTIONS, HeaderValue::from_static(xfo));
}

fn rewrite_request<B: SomeRequestBuilder>(mut req: B, options: &TargetHTTPOptions) -> Result<B> {
    for (k, v) in &options.headers {
        let name = HeaderName::try_from(k)?;
        // On a target with `signed_statement` on, the statement header is
        // Warpgate's alone: a configured copy (the admin API refuses one now,
        // but an older configuration may hold it) is dropped like a caller's,
        // so with no statement made nothing under that name reaches upstream.
        if options.signed_statement && name.as_str() == STATEMENT_HEADER {
            continue;
        }
        // Only Warpgate says which sign-out scopes a session has, in any
        // spelling the target may read as the same.
        if name
            .as_str()
            .replace(|c: char| !c.is_ascii_alphanumeric(), "-")
            == X_WARPGATE_SIGN_OUT.as_str()
        {
            continue;
        }
        // From bytes: the configured value may be UTF-8.
        req = req.set_header(name, HeaderValue::from_bytes(v.as_bytes())?);
    }
    Ok(req)
}

/// Apply the target URL's embedded credentials (`user:pass@host`) as the
/// upstream `Authorization` header, if the URL carries any. Both proxy paths
/// run it after the caller's and the configured headers. It replaces the header, so a caller can
/// never send their own value beside, or instead of, the one the target's URL
/// configures.
fn apply_url_credentials<B: SomeRequestBuilder>(
    req: B,
    authorization_header: Option<HeaderValue>,
) -> B {
    match authorization_header {
        Some(value) => req.set_header(http::header::AUTHORIZATION, value),
        None => req,
    }
}

/// The authorization a request runs as: the session's own, or, on a target-host
/// session, the one its bound authorization converts to
/// (`inject_request_authorization` admits it as the same).
pub(crate) fn session_request_auth(session: &Session) -> Option<SessionAuthorization> {
    session.get_auth().or_else(|| {
        session
            .get_bound_auth()
            .map(|bound| bound.as_session_authorization())
    })
}

/// What the signed session statement says for this request, or `None` when it
/// says nothing: no signed-in session, or a ticket session (a ticket is a
/// credential for one target, never a sign-in). Read from the browser session,
/// never from anything the caller sent.
fn statement_claims(
    session: &Session,
    target_id: TargetId,
    method: &str,
    path_and_query: &str,
    now: i64,
) -> Option<StatementClaims> {
    // A target-host session vouches for its user on its own target alone.
    if session.get_auth().is_none()
        && session
            .get_bound_auth()
            .is_some_and(|bound| bound.target_id != target_id)
    {
        return None;
    }
    let SessionAuthorization::User { user_id, username } = session_request_auth(session)? else {
        return None;
    };
    let Some(jti) = new_jti() else {
        warn!(
            "Could not read the operating system's random number generator for the session statement; none is sent"
        );
        return None;
    };
    Some(StatementClaims {
        aud: target_id.to_string(),
        sub: user_id.to_string(),
        name: username,
        auth: StatementAuth::User,
        last_sso_at: session.get_last_sso_at().map(|at| at.unix_timestamp()),
        iat: now,
        exp: now + STATEMENT_TTL_SECS,
        jti,
        m: method.to_owned(),
        p: path_and_query.to_owned(),
        sh: session.get_session_id().map(|id| session_hash(id.0)),
    })
}

/// The header value for this request: the statement, signed with `key`.
/// Sensitive, so that no debug output of the request shows it.
fn statement_header_value(
    session: &Session,
    key: &ActiveStatementKey,
    target_id: TargetId,
    method: &str,
    path_and_query: &str,
    now: i64,
) -> Option<HeaderValue> {
    let claims = statement_claims(session, target_id, method, path_and_query, now)?;
    let signed = match sign_statement(&key.kid, &key.key, &claims) {
        Ok(signed) => signed,
        Err(error) => {
            warn!(%error, "Could not sign the session statement; none is sent");
            return None;
        }
    };
    let mut value = HeaderValue::from_str(&signed).ok()?;
    value.set_sensitive(true);
    Some(value)
}

/// The production gate: the header value for `session` on a target with
/// `options` and Warpgate's own `base_host`, or `None` when the target does
/// not sign a statement (see [`signs_statement`]) or [`statement_header_value`] makes none.
#[allow(clippy::too_many_arguments)] // the gate takes what its two callers hold
fn gated_statement_header_value(
    session: &Session,
    options: &TargetHTTPOptions,
    base_host: Option<&str>,
    key: &ActiveStatementKey,
    target_id: TargetId,
    method: &str,
    path_and_query: &str,
    now: i64,
) -> Option<HeaderValue> {
    if !signs_statement(options, base_host) {
        return None;
    }
    statement_header_value(session, key, target_id, method, path_and_query, now)
}

/// The path and query the upstream will receive for `uri`: reqwest parses the
/// address with `url::Url`, which resolves dot segments (`/a/../b` goes out as
/// `/b`) and percent-encodes some query characters, so the statement signs that
/// form, not the raw one. The WebSocket path hands the `http::Uri` to
/// tungstenite, which sends it as it is (`url_normalised` false). Falls back
/// to the raw form if it cannot be parsed (the request would fail to build
/// then anyway).
fn upstream_path_and_query(uri: &Uri, url_normalised: bool) -> String {
    let raw = || {
        uri.path_and_query()
            .map_or("/", PathAndQuery::as_str)
            .to_owned()
    };
    if !url_normalised {
        return raw();
    }
    match Url::parse(&uri.to_string()) {
        Ok(url) => url[url::Position::BeforePath..url::Position::AfterQuery].to_owned(),
        Err(_) => raw(),
    }
}

/// Whether a target gets a statement at all: it has `signed_statement` on and
/// is either not bound to a host, or bound to Warpgate's own host
/// (`base_host`, the one the session cookie is scoped to) or a subdomain of
/// it, where the session cookie is sent. Any other bound host is the target's
/// own site, outside that cookie, with no Warpgate sign-in behind it that a
/// statement could vouch for, so none is made there. When `base_host` is not
/// known, a bound host gets none.
fn signs_statement(options: &TargetHTTPOptions, base_host: Option<&str>) -> bool {
    if !options.signed_statement {
        return false;
    }
    match options.external_host.as_deref() {
        None | Some("") => true,
        Some(bound) => base_host.is_some_and(|base| host_is_within(bound, base)),
    }
}

/// The session statement for a request to `uri` on a target with
/// `signed_statement` on; `None` (no header) when the target has it off, no
/// active key can be read, or the session is not a signed-in one. `uri` is
/// the upstream address as forwarded, so the path and query are signed as the
/// target will see them.
async fn session_statement(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    target_id: TargetId,
    options: &TargetHTTPOptions,
    uri: &Uri,
    url_normalised: bool,
) -> Result<Option<HeaderValue>> {
    let base_host = if options.external_host.as_deref().is_none_or(str::is_empty) {
        None
    } else {
        session_cookie_base_host(&*ctx.services().config.lock().await).await
    };
    session_statement_with_key(
        req,
        base_host.as_deref(),
        target_id,
        options,
        uri,
        url_normalised,
        async || active_statement_key(&ctx.services().db).await,
    )
    .await
}

/// [`session_statement`] with Warpgate's own `base_host` and the way to read
/// the active key given, so the decision can run without a database.
async fn session_statement_with_key<K: std::ops::Deref<Target = ActiveStatementKey>>(
    req: &Request,
    base_host: Option<&str>,
    target_id: TargetId,
    options: &TargetHTTPOptions,
    uri: &Uri,
    url_normalised: bool,
    read_key: impl AsyncFnOnce() -> Result<Option<K>, WarpgateError>,
) -> Result<Option<HeaderValue>> {
    if !signs_statement(options, base_host) {
        return Ok(None);
    }
    let session = <&Session>::from_request_without_body(req).await?;
    if !matches!(
        session_request_auth(session),
        Some(SessionAuthorization::User { .. })
    ) {
        return Ok(None);
    }
    let key = match read_key().await {
        Ok(Some(key)) => key,
        Ok(None) => return Ok(None),
        Err(error) => {
            warn!(%error, "Could not read the session statement key; none is sent");
            return Ok(None);
        }
    };
    let path_and_query = upstream_path_and_query(uri, url_normalised);
    Ok(gated_statement_header_value(
        session,
        options,
        base_host,
        &key,
        target_id,
        req.method().as_str(),
        &path_and_query,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    ))
}

/// Set the session statement as the LAST header step both proxy paths run,
/// after the target's configured headers and the URL credentials, with
/// replace semantics: upstream sees one copy, Warpgate's, whatever an earlier
/// step put under the name.
fn apply_session_statement<B: SomeRequestBuilder>(req: B, statement: Option<HeaderValue>) -> B {
    match statement {
        Some(value) => req.set_header(HeaderName::from_static(STATEMENT_HEADER), value),
        None => req,
    }
}

/// Tells a target with `sign_out_return` set which `scope`s its page's
/// sign-out form may use for this session ([`sign_out_scopes`]). Not sent for
/// a ticket, a token or an anonymous visitor, whom that call refuses. The
/// caller's own copy is dropped with every `x-warpgate-*` header
/// (`copy_server_request`).
async fn inject_sign_out_scopes<B: SomeRequestBuilder>(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    target_id: TargetId,
    options: &TargetHTTPOptions,
    target: B,
) -> Result<B> {
    if options.sign_out_return_path().is_none()
        || !matches!(ctx.auth, RequestAuthorization::Session(_))
    {
        return Ok(target);
    }
    let session = <&Session>::from_request_without_body(req).await?;
    let on_own_host = !embeds_session_ui(options);
    let provider = match (session.get_auth(), session.get_bound_auth()) {
        (Some(SessionAuthorization::User { .. }), _) if !on_own_host => {
            session.get_sso_login_state().map(Into::into)
        }
        (None, Some(bound)) if on_own_host && bound.target_id == target_id => {
            session.get_bound_login_provider()
        }
        _ => return Ok(target),
    };
    let scopes = sign_out_scopes(provider.as_ref(), &*ctx.services().config.lock().await);
    Ok(target.set_header(
        X_WARPGATE_SIGN_OUT.clone(),
        HeaderValue::from_static(scopes),
    ))
}

/// Whether both addresses name the same host and port. A scheme's default port
/// counts as no port, so `http://app` and `https://app:443` are the same;
/// credentials in either are not looked at.
fn same_host_and_port(a: &Url, b: &Url) -> bool {
    a.host() == b.host() && a.port() == b.port()
}

/// Whether the target answered a request for `uri` with a redirect to the same
/// address, over https in place of http. Rewritten to the browser's address it
/// is the address the browser has just asked for, so it would go round. A
/// status that turns another method into a GET does not repeat the request.
fn only_redirects_to_https(method: &Method, uri: &Uri, response: &Response) -> bool {
    let repeats = match response.status() {
        StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => true,
        StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER => {
            matches!(*method, Method::GET | Method::HEAD)
        }
        _ => false,
    };
    if !repeats || uri.scheme() != Some(&Scheme::HTTP) {
        return false;
    }
    let Ok(asked) = Url::parse(&uri.to_string()) else {
        return false;
    };
    response
        .header(http::header::LOCATION)
        .and_then(|location| asked.join(location).ok())
        .is_some_and(|location| {
            location.scheme() == "https"
                && same_host_and_port(&asked, &location)
                && asked.path() == location.path()
                && asked.query() == location.query()
        })
}

/// Makes the target's answer to a request for `source_uri`, its address without
/// credentials, fit for the browser.
fn rewrite_response(resp: &mut Response, source_uri: &Uri) -> Result<()> {
    let headers = resp.headers_mut();

    if let Some(value) = headers.get_mut(http::header::LOCATION) {
        let source = Url::parse(&source_uri.to_string())?;
        let location = source.join(value.to_str()?)?;
        let redirect_uri = Uri::try_from(location.to_string())?;

        if same_host_and_port(&location, &source) {
            let old_value = value.clone();
            // Browsers read a leading `//` or `/\` as the start of a host. An
            // encoded slash is part of the path to them, and is kept.
            let mut rewritten = format!(
                "/{}",
                redirect_uri
                    .path_and_query()
                    .context("No path in URL")?
                    .as_str()
                    .trim_start_matches(['/', '\\'])
            );
            // `http::Uri` has no fragment component, so `path_and_query()` above
            // drops any `#fragment`. `url::Url` keeps it: re-append it so a
            // redirect like `/@warpgate#/login?next=<page>` survives the
            // authority rewrite. Without it a hash-routed login page never
            // receives `next`, and after login the user lands on the bare
            // gateway menu instead of the page they asked for.
            if let Some(fragment) = location.fragment() {
                rewritten.push('#');
                rewritten.push_str(fragment);
            }
            *value = rewritten.parse()?;
            if let (Some(old), Some(new)) = (redirect_for_log(&old_value), redirect_for_log(value))
            {
                debug!("Rewrote a redirect from {old:?} to {new:?}");
            } else {
                debug!("Rewrote a redirect");
            }
        }
    }

    // Warpgate's own session cookie, and nameless cookies (which browsers send
    // back as their bare value), are never set by a target. A `Set-Cookie` that
    // cannot be parsed is dropped too, not forwarded as is: it could carry a
    // `Domain` that was never stripped.
    let set_cookies: Vec<HeaderValue> = headers
        .get_all(http::header::SET_COOKIE)
        .iter()
        .cloned()
        .collect();
    headers.remove(http::header::SET_COOKIE);
    for value in set_cookies {
        if target_set_cookie_is_dropped(&value) {
            warn!(
                cookie_name = set_cookie_name_for_log(&value).as_deref(),
                "Dropped a response cookie without a name or named like Warpgate's own"
            );
            continue;
        }
        match rewrite_set_cookie(&value) {
            Ok(rewritten) => {
                headers.append(http::header::SET_COOKIE, rewritten);
            }
            Err(error) => {
                warn!(
                    ?error,
                    cookie_name = set_cookie_name_for_log(&value).as_deref(),
                    "Dropped an unparseable response cookie"
                );
            }
        }
    }

    Ok(())
}

fn rewrite_set_cookie(value: &HeaderValue) -> anyhow::Result<HeaderValue> {
    let mut cookie = Cookie::parse(value.to_str()?)?;
    // Some apps clear a cookie by re-setting it with an expiration
    // in the past. We keep these as-is
    // https://github.com/warp-tech/warpgate/issues/2112
    if let Some(cookie::Expiration::DateTime(expires)) = cookie.expires()
        && expires >= cookie::time::OffsetDateTime::now_utc()
    {
        cookie.set_expires(cookie::Expiration::Session);
    }
    // the domain set by the target isn't going to match the actual host anyway
    // https://github.com/warp-tech/warpgate/issues/2048
    cookie.unset_domain();
    Ok(cookie.to_string().parse()?)
}

/// The longest cookie name, in bytes, that is logged whole.
const LOGGED_COOKIE_NAME_MAX_BYTES: usize = 64;

/// `name` cut to at most `LOGGED_COOKIE_NAME_MAX_BYTES` bytes, on a char
/// boundary, with a `…` after the cut; a name that fits is returned as is.
fn truncated_cookie_name(name: &str) -> String {
    if name.len() <= LOGGED_COOKIE_NAME_MAX_BYTES {
        return name.to_owned();
    }
    let mut end = LOGGED_COOKIE_NAME_MAX_BYTES;
    loop {
        if let Some(head) = name.get(..end) {
            return format!("{head}…");
        }
        end -= 1;
    }
}

/// The cookie name of a `Set-Cookie` value, for a log line: only the name,
/// never the value; none if there is no `name=` or it is not plain ASCII.
/// A name longer than 64 bytes is cut and followed by a `…`.
fn set_cookie_name_for_log(value: &HeaderValue) -> Option<String> {
    let bytes = value.as_bytes();
    let name = bytes.get(..bytes.iter().position(|&b| b == b'=')?)?;
    let name = std::str::from_utf8(name).ok()?.trim();
    (!name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
    .then(|| truncated_cookie_name(name))
}

/// Whether a target's `Set-Cookie` value is dropped: it is nameless, or names
/// one of Warpgate's cookies, a handoff's key included. The name is read as the browser stores it
/// (RFC 6265: the text before the first `=` of the first `;`-separated part,
/// trimmed; with no `=` the cookie is nameless) and compared through the same
/// helper as the request side ([`is_warpgate_cookie_name`]: decoded, trimmed,
/// ASCII case-insensitive, so a look-alike is dropped too).
fn target_set_cookie_is_dropped(value: &HeaderValue) -> bool {
    let value = String::from_utf8_lossy(value.as_bytes());
    let pair = value.split(';').next().unwrap_or_default();
    let name = pair.split_once('=').map_or("", |(name, _)| name);
    name.trim().is_empty() || is_warpgate_cookie_name(name) || is_key_cookie_name(name)
}

/// The caller's `Cookie` headers as the target receives them: every cookie
/// except Warpgate's own, a handoff's key included, joined into one header. A header is read as UTF-8,
/// not only visible ASCII; a header that is not UTF-8, or a part that is
/// not a cookie, is left out. Never an error: a cookie the browser holds,
/// planted for a parent domain or not, must not stop the page being served.
fn cookie_header_for_target(req: &Request) -> Option<String> {
    let mut cookies = Vec::new();

    for value in req.headers().get_all(http::header::COOKIE) {
        let Ok(value) = std::str::from_utf8(value.as_bytes()) else {
            continue;
        };
        for cookie in Cookie::split_parse(value) {
            let Ok(cookie) = cookie else {
                continue;
            };
            if !is_warpgate_cookie_name(cookie.name()) && !is_key_cookie_name(cookie.name()) {
                cookies.push(cookie.stripped().to_string());
            }
        }
    }

    (!cookies.is_empty()).then(|| cookies.join("; "))
}

/// Whether an `Authorization` value uses Warpgate's own scheme: the first
/// whitespace-separated token, after any leading whitespace, compared without
/// regard to case.
///
/// This is deliberately wider than the `Warpgate <ticket>` form a ticket is
/// read from ([`warpgate_common_http::authorization_token`]): a bare scheme, a
/// tab or a leading space is still a credential aimed at Warpgate.
fn is_warpgate_authorization(value: &str) -> bool {
    value
        .split_ascii_whitespace()
        .next()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(WARPGATE_AUTH_SCHEME))
}

/// The client's `Authorization` header without a ticket presented with the
/// Warpgate scheme, which would let the target replay it against Warpgate. A
/// value that is not valid text is left out too.
fn authorization_header_for_target(req: &Request) -> Option<String> {
    let values: Vec<_> = req
        .headers()
        .get_all(http::header::AUTHORIZATION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter(|value| !is_warpgate_authorization(value))
        .collect();
    (!values.is_empty()).then(|| values.join("; "))
}

/// The client's `Referer` header without a ticket. A page opened with
/// `?warpgate-ticket=<ticket>` has the ticket in its address, and the browser
/// sends that address as the `Referer` of the requests the page makes. The
/// rest of the address is forwarded unchanged.
fn referer_header_for_target(req: &Request) -> Option<String> {
    let values: Vec<_> = req
        .headers()
        .get_all(http::header::REFERER)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(without_ticket_query_param)
        .collect();
    (!values.is_empty()).then(|| values.join("; "))
}

fn copy_server_request<B: SomeRequestBuilder>(req: &Request, mut target: B) -> Result<B> {
    let filter = ForwardFilter::new(req.headers());
    for k in req.headers().keys() {
        // Hop-by-hop headers, any header the caller's `Connection` header
        // lists, and a `Content-Length` that accompanied `Transfer-Encoding`
        // describe the caller's connection and are not forwarded.
        if !filter.allows(k) {
            continue;
        }
        if k == http::header::COOKIE {
            if let Some(value) = cookie_header_for_target(req) {
                // From bytes: a cookie may be UTF-8, which a conversion from
                // text refuses, and that would fail the whole request.
                let value = HeaderValue::from_bytes(value.as_bytes())?;
                target = target.header(k.clone(), value);
            }
            continue;
        }
        if k == http::header::AUTHORIZATION {
            if let Some(value) = authorization_header_for_target(req) {
                target = target.header(k.clone(), value);
            }
            continue;
        }
        if k == http::header::REFERER {
            if let Some(value) = referer_header_for_target(req) {
                target = target.header(k.clone(), value);
            }
            continue;
        }
        target = target.header(
            k.clone(),
            req.headers()
                .get_all(k)
                .iter()
                .map(|v| v.to_str().map(|x| x.to_string()))
                .filter_map(|x| x.ok())
                .collect::<Vec<_>>()
                .join("; "),
        );
    }
    Ok(target)
}

fn target_accept_encoding(req: &Request) -> HeaderValue {
    let wants_html = req
        .headers()
        .get_all(http::header::ACCEPT)
        .iter()
        .any(|v| v.to_str().is_ok_and(|v| v.contains("text/html")));
    if wants_html {
        // we need a parseable body for manipulation
        return HeaderValue::from_static("identity");
    }
    passthrough_accept_encoding(req.headers())
}

fn inject_forwarding_headers<B: SomeRequestBuilder>(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    mut target: B,
) -> B {
    if let Some(host) = ctx.trusted_host_header(req) {
        target = target.header(X_FORWARDED_HOST.clone(), host);
    }
    target = target.header(X_FORWARDED_PROTO.clone(), ctx.trusted_proto(req).as_str());
    if let Some(ip) = ctx.trusted_client_ip(req) {
        target = target.header(X_FORWARDED_FOR.clone(), ip);
    }
    target
}

/// Whether a target is told the name of a ticket session's user: only when its
/// configured headers hold a non-empty `X-Cove-Backend-Token` (the name in any
/// letter case). A target with that header can tell that a request came
/// through Warpgate, so it can rely on the name; any other target is sent the
/// authentication type alone. Reads the target's configuration, never the
/// caller's headers. If the name is configured in several spellings, each must
/// have a value.
fn target_is_told_ticket_user(options: &TargetHTTPOptions) -> bool {
    let mut has_value = options
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(BACKEND_TOKEN_HEADER))
        .map(|(_, value)| !value.trim().is_empty())
        .peekable();
    has_value.peek().is_some() && has_value.all(|has_value| has_value)
}

/// Adds the identity headers of the request's session and the encoding the
/// proxy accepts. A signed-in user is always named; a ticket's user only to a
/// target [`target_is_told_ticket_user`] accepts. The kind of session is read
/// from the browser session, not from the request's authorization: on a public
/// target the latter is a `Ticket` for a signed-in user too.
async fn inject_own_headers<B: SomeRequestBuilder>(
    req: &Request,
    options: &TargetHTTPOptions,
    mut target: B,
) -> Result<B> {
    let session = <&Session>::from_request_without_body(req).await?;
    // An anonymous visitor of a public target is no user: the target gets no
    // identity header at all (the caller's own `x-warpgate-*` were dropped in
    // `copy_server_request`).
    if let Some(auth) =
        session_request_auth(session).filter(|auth| !is_public_session_authorization(auth))
    {
        let (authentication_type, named) = match &auth {
            SessionAuthorization::Ticket { .. } => ("ticket", target_is_told_ticket_user(options)),
            SessionAuthorization::User { .. } => ("user", true),
        };
        if named {
            target = target.header(&X_WARPGATE_USERNAME, auth.username());
        }
        target = target.header(&X_WARPGATE_AUTHENTICATION_TYPE, authentication_type);
    }
    target = target.header(http::header::ACCEPT_ENCODING, target_accept_encoding(req));
    Ok(target)
}

/// The headers an upstream request served for `req` carries from the
/// caller's own headers and the proxy's identity headers, built in the order
/// `proxy_normal_request` and `proxy_websocket_request` build them, for a
/// target that is told a ticket's user ([`target_is_told_ticket_user`]).
#[cfg(test)]
pub(crate) async fn upstream_headers_for_test(req: &Request) -> http::HeaderMap {
    let options = serde_json::from_value(serde_json::json!({
        "url": "http://upstream.example/",
        "headers": {BACKEND_TOKEN_HEADER: "configured"},
    }))
    .expect("valid target options");
    upstream_headers_with_options_for_test(req, &options).await
}

/// [`upstream_headers_for_test`] for a target with `options`.
#[cfg(test)]
pub(crate) async fn upstream_headers_with_options_for_test(
    req: &Request,
    options: &TargetHTTPOptions,
) -> http::HeaderMap {
    let builder =
        copy_server_request(req, http::Request::builder()).expect("copying the caller's headers");
    inject_own_headers(req, options, builder)
        .await
        .expect("adding the identity headers")
        .headers_ref()
        .expect("a valid upstream request")
        .clone()
}

#[allow(clippy::too_many_arguments)]
pub async fn proxy_normal_request(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    body: Body,
    client_cache: &HttpClientCache,
    admitted: AdmittedTarget<TargetHTTPOptions>,
    close_rx: broadcast::Receiver<()>,
    keepalive_guard: Option<SessionKeepaliveGuard>,
) -> poem::Result<Response> {
    let options = admitted.specific_target().options();
    // The client connects through the socket itself; checked on each request.
    checked_unix_socket(req, options)?;

    let client = client_cache
        .get_or_build(&admitted.target().name, options, || async {
            build_client(options)
        })
        .await?;

    proxy_normal_inner(
        req,
        ctx,
        body,
        &client,
        admitted.target().id,
        &admitted.target().name,
        options,
        close_rx,
        keepalive_guard,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_normal_inner(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    body: Body,
    client: &reqwest::Client,
    target_id: TargetId,
    target_name: &str,
    options: &TargetHTTPOptions,
    mut close_rx: broadcast::Receiver<()>,
    keepalive_guard: Option<SessionKeepaliveGuard>,
) -> poem::Result<Response> {
    let uri = construct_uri(req, options, false)?;
    tracing::debug!("URI: {}", upstream_uri_for_log(&uri));

    let (authorization_header, uri) = extract_basic_auth(uri)?;

    let mut client_request = client.request(req.method().into(), uri.to_string());

    client_request = copy_server_request(req, client_request)?;
    client_request = inject_forwarding_headers(req, ctx, client_request);
    client_request = inject_own_headers(req, options, client_request).await?;
    client_request = rewrite_request(client_request, options)?;
    client_request = apply_url_credentials(client_request, authorization_header);
    client_request = inject_sign_out_scopes(req, ctx, target_id, options, client_request).await?;
    client_request = apply_session_statement(
        client_request,
        session_statement(req, ctx, target_id, options, &uri, true).await?,
    );

    if req.headers().contains_key(http::header::CONTENT_LENGTH)
        || req.headers().contains_key(http::header::TRANSFER_ENCODING)
    {
        client_request = client_request.body(reqwest::Body::wrap_stream(body.into_bytes_stream()));
    }

    let client_request = client_request.build().context("Could not build request")?;
    let ends_at = keepalive_guard
        .as_ref()
        .and_then(SessionKeepaliveGuard::ends_at);
    let client_response = tokio::select! {
        result = execute(client, options, client_request) => {
            result.map_err(upstream_request_failed)?
        }
        () = session_over(&mut close_rx, ends_at) => {
            let error = session_over_error();
            log_if_gone(req, ctx, &error).await;
            return Err(error);
        }
    };
    let status = client_response.status();

    let mut response: Response = "".into();

    copy_client_response(&client_response, &mut response);

    let repeats =
        !client_may_follow(options) && only_redirects_to_https(req.method(), &uri, &response);
    if repeats && response.headers().contains_key(http::header::SET_COOKIE) {
        // With the cookie the next answer may be another one, so the browser
        // has to ask again and not take a stored redirect.
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    } else if repeats {
        warn!(
            target_name,
            "The target redirects each request to the same address over https, which Warpgate does \
             not follow for a target with a path allowlist or signed statements: give the target \
             an https URL, with TLS not disabled"
        );
        return Ok(Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .content_type("text/plain; charset=utf-8")
            .body(
                "This target cannot be opened as it is set up. The reason is in Warpgate's log.",
            ));
    }

    // The embedded UI can go in if the response is a usable HTML page - we for example
    // don't want to embed into a 404 page or a JS file - and it has something to show:
    // the session menu, the login banner, or both. An encoded body can't be edited.
    // Not on a host bound to the target: the embedded UI reads `info` and
    // signs out, which that host does not serve ([`embeds_session_ui`]).
    let embed_ui = page_takes_session_ui(options, &response)
        && ctx
            .parameters()
            .await
            .map_or(true, |p| p.show_session_menu || p.banner_text().is_some());
    if let Err(error) = copy_client_body(
        client_response,
        &mut response,
        embed_ui,
        close_rx,
        keepalive_guard,
    )
    .await
    {
        log_if_gone(req, ctx, &error).await;
        return Err(error);
    }

    log_request_result(
        req.method(),
        req.original_uri(),
        get_client_ip(req, ctx.services()).await.as_deref(),
        status,
    );

    rewrite_response(&mut response, &uri)?;
    Ok(response)
}

/// `host` without a port, a trailing dot and upper case; `None` if nothing is
/// left. Handles a bracketed IPv6 literal.
fn normalised_host(host: &str) -> Option<String> {
    let host = if let Some(rest) = host.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(inner, _)| inner)
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
            _ => host,
        }
    };
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Whether `host` is `base_host` or a subdomain of it, on whole DNS labels,
/// case-insensitively, ignoring one trailing dot and any port. False when
/// either is empty (an empty base matches nothing).
pub(crate) fn host_is_within(host: &str, base_host: &str) -> bool {
    let (Some(host), Some(base)) = (normalised_host(host), normalised_host(base_host)) else {
        return false;
    };
    host == base
        || host
            .strip_suffix(base.as_str())
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Whether the embedded UI (session menu and banner) may go into this
/// target's pages. A target bound to a host (`external_host`) is served only
/// on that host, which serves none of the routes the embedded UI calls
/// (`is_served_on_bound_host`), so its pages get none; it would show nothing
/// and its links would 404.
fn embeds_session_ui(options: &TargetHTTPOptions) -> bool {
    options.external_host.as_deref().is_none_or(str::is_empty)
}

/// Whether the embedded UI may go into this response of the target's: only
/// where the target's pages take it at all ([`embeds_session_ui`]), and only
/// into a usable HTML page whose body can be edited.
fn page_takes_session_ui(options: &TargetHTTPOptions, response: &Response) -> bool {
    embeds_session_ui(options)
        && response.status() == StatusCode::OK
        && !response
            .headers()
            .contains_key(http::header::CONTENT_ENCODING)
        && response
            .content_type()
            .is_some_and(|content_type| content_type.starts_with("text/html"))
}

/// Resolves when the browser session a request runs on is over: revoked, or at
/// its end, a fixed time after its sign-in.
async fn session_over(close_rx: &mut broadcast::Receiver<()>, ends_at: Option<SystemTime>) {
    tokio::select! {
        _ = close_rx.recv() => {}
        () = warpgate_common_http::session_ended_at(ends_at) => {}
    }
}

/// The answer to a request whose session was over before the browser got any
/// of the target's answer.
fn session_over_error() -> poem::Error {
    gone_error()
}

/// A 410 with an empty body. Browsers may store a 410 that does not forbid it,
/// and would show it again to the next session.
fn gone_error() -> poem::Error {
    poem::Error::from_response(
        Response::builder()
            .status(StatusCode::GONE)
            .header(http::header::CACHE_CONTROL, "no-store")
            .finish(),
    )
}

/// Logs a request that ended with [`session_over_error`], or gave its viewer
/// slot up, as the 410 it is answered with: the target may have acted on it.
/// False, with nothing logged, for any other error.
async fn log_if_gone(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    error: &poem::Error,
) -> bool {
    let status = error.status();
    if status != StatusCode::GONE {
        return false;
    }
    log_request_result(
        req.method(),
        req.original_uri(),
        get_client_ip(req, ctx.services()).await.as_deref(),
        status,
    );
    true
}

async fn copy_client_body(
    client_response: reqwest::Response,
    response: &mut Response,
    embed_ui: bool,
    mut close_rx: broadcast::Receiver<()>,
    keepalive_guard: Option<SessionKeepaliveGuard>,
) -> poem::Result<()> {
    let ends_at = keepalive_guard
        .as_ref()
        .and_then(SessionKeepaliveGuard::ends_at);
    let body = if embed_ui {
        tokio::select! {
            body = buffer_response(client_response, MAX_EMBED_PAGE_BYTES) => {
                body.map_err(anyhow::Error::from)?
            }
            () = session_over(&mut close_rx, ends_at) => return Err(session_over_error()),
        }
    } else {
        UpstreamBody::Streamed(client_response.bytes_stream().boxed())
    };
    let body = match body {
        UpstreamBody::Buffered(page) => return Ok(embed_ui_into_page(&page, response)?),
        UpstreamBody::Streamed(body) => {
            body.map_err(|error| std::io::Error::other(error.without_url()))
        }
    };
    let guarded = futures::stream::unfold(
        (body, close_rx, keepalive_guard),
        move |(mut body, mut close_rx, keepalive_guard)| async move {
            // A response still streaming when the session is over is cut.
            tokio::select! {
                item = body.next() => item.map(|item| {
                    (item, (body, close_rx, keepalive_guard))
                }),
                () = session_over(&mut close_rx, ends_at) => None,
            }
        },
    );
    response.set_body(Body::from_bytes_stream(guarded));
    Ok(())
}

/// A request to the target that failed, as the gateway error it becomes. The
/// URL is dropped: its query is the caller's, and this error reaches the log.
fn upstream_request_failed(error: reqwest::Error) -> poem::Error {
    poem::error::BadGateway(error.without_url())
}

fn embed_ui_into_page(page: &[u8], response: &mut Response) -> Result<()> {
    let content = String::from_utf8_lossy(page);

    let script_manifest = lookup_built_file("src/embed/index.ts")?;

    let mut inject = format!(
        r#"<script type="module" src="/@warpgate/{}"></script>"#,
        script_manifest.file
    );
    for css_file in script_manifest.css.unwrap_or_default() {
        let _ = write!(
            &mut inject,
            r#"<link rel="stylesheet" href="/@warpgate/{css_file}" />"#
        );
    }

    let before = "</head>";
    let content = content.replacen(before, &format!("{inject}{before}"), 1);

    response.headers_mut().remove(http::header::CONTENT_LENGTH);
    response
        .headers_mut()
        .remove(http::header::CONTENT_ENCODING);
    response.headers_mut().remove(http::header::CONTENT_TYPE);
    response
        .headers_mut()
        .remove(http::header::TRANSFER_ENCODING);
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse()?,
    );
    response.set_body(content);
    Ok(())
}

pub async fn proxy_websocket_request(
    req: &Request,
    ws: WebSocket,
    ctx: &AuthenticatedRequestContext,
    admitted: AdmittedTarget<TargetHTTPOptions>,
    close_rx: broadcast::Receiver<()>,
    keepalive_guard: SessionKeepaliveGuard,
    viewer: Option<ViewerLease>,
) -> poem::Result<impl IntoResponse> {
    let target_id = admitted.target().id;
    let options = admitted.specific_target().options().clone();
    proxy_ws(
        req,
        ws,
        ctx,
        target_id,
        options,
        close_rx,
        keepalive_guard,
        viewer,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_ws(
    req: &Request,
    ws: WebSocket,
    ctx: &AuthenticatedRequestContext,
    target_id: TargetId,
    options: TargetHTTPOptions,
    close_rx: broadcast::Receiver<()>,
    keepalive_guard: SessionKeepaliveGuard,
    viewer: Option<ViewerLease>,
) -> poem::Result<impl IntoResponse> {
    let uri = construct_uri(req, &options, true)?;
    let result = proxy_ws_inner(
        req,
        ws,
        uri.clone(),
        ctx,
        target_id,
        options,
        close_rx,
        keepalive_guard,
        viewer,
    )
    .await;
    if let Err(error) = &result {
        log_websocket_not_opened(req, ctx, &uri, error).await;
    }
    result
}

/// Logs a WebSocket that was not opened: as an error, or as an ordinary request
/// when its session ended first.
async fn log_websocket_not_opened(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    uri: &Uri,
    error: &poem::Error,
) {
    if !log_if_gone(req, ctx, error).await {
        tracing::error!(uri = %upstream_uri_for_log(uri), ?error, "WebSocket proxy failed");
    }
}

/// Logs the target accepting a WebSocket upgrade. The address goes through
/// [`upstream_uri_for_log`]: no query value and no userinfo of the target's
/// URL reaches the log.
fn log_websocket_upgrade(status: StatusCode, uri: &Uri) {
    tracing::info!("{:?} {:?} - WebSocket", status, upstream_uri_for_log(uri));
}

/// A redirect's `Location` for logs, with its query values redacted, or
/// `None` when it is not an address `http::Uri` accepts: such a value is not
/// logged at all. A fragment is never logged.
fn redirect_for_log(value: &HeaderValue) -> Option<String> {
    let uri: Uri = value.to_str().ok()?.parse().ok()?;
    Some(upstream_uri_for_log(&uri))
}

/// Remove the username/password from the URL before using it for the Host header
fn extract_basic_auth(uri: Uri) -> anyhow::Result<(Option<HeaderValue>, Uri)> {
    let uri_authority = uri
        .authority()
        .ok_or(WarpgateError::NoHostInUrl)?
        .to_string();
    let parts = uri_authority.split('@').collect::<Vec<_>>();

    let host = parts.last().context("URL authority is empty")?;

    let uri = {
        let mut parts = uri.into_parts();
        parts.authority = Some(Authority::from_str(host)?);
        Uri::from_parts(parts)?
    };

    if parts.len() == 1 {
        return Ok((None, uri));
    }

    #[allow(clippy::indexing_slicing)] // checked
    let creds = parts[0];

    let auth_header = format!("Basic {}", BASE64.encode(creds.as_bytes()));

    let auth_value = HeaderValue::from_str(&auth_header)?;

    Ok((Some(auth_value), uri))
}

#[allow(clippy::too_many_arguments)]
async fn proxy_ws_inner(
    req: &Request,
    ws: WebSocket,
    uri: Uri,
    ctx: &AuthenticatedRequestContext,
    target_id: TargetId,
    options: TargetHTTPOptions,
    mut close_rx: broadcast::Receiver<()>,
    keepalive_guard: SessionKeepaliveGuard,
    mut viewer: Option<ViewerLease>,
) -> poem::Result<impl IntoResponse> {
    let (authorization_header, uri) = extract_basic_auth(uri)?;
    let mut client_request = http::request::Builder::new()
        .uri(uri.clone())
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .header(
            http::header::SEC_WEBSOCKET_KEY,
            tungstenite::handshake::client::generate_key(),
        )
        // tungstenite requires an explicit Host header
        .header(
            http::header::HOST,
            uri.authority()
                .ok_or(WarpgateError::NoHostInUrl)
                .context("no authority in the URL")?
                .to_string(),
        );

    client_request = copy_server_request(req, client_request)?;
    client_request = inject_forwarding_headers(req, ctx, client_request);
    client_request = inject_own_headers(req, &options, client_request).await?;
    client_request = rewrite_request(client_request, &options)?;
    client_request = apply_url_credentials(client_request, authorization_header);
    client_request = inject_sign_out_scopes(req, ctx, target_id, &options, client_request).await?;
    client_request = apply_session_statement(
        client_request,
        session_statement(req, ctx, target_id, &options, &uri, false).await?,
    );

    let tls_config =
        configure_tls_connector(!options.tls.verify, false, None, options.tls.crypto_level)
            .map_err(poem::error::InternalServerError)?;
    let connector = Connector::Rustls(Arc::new(tls_config));

    let (browser_config, target_config) = websocket_configs(&ctx.auth);
    let ws = ws.config(browser_config);
    let connect = connect_target_websocket(
        req,
        &options,
        client_request
            .body(())
            .map_err(poem::error::InternalServerError)?,
        connector,
        Some(target_config),
    );
    let (client, client_response) = tokio::select! {
        result = connect => result?,
        () = session_over(&mut close_rx, keepalive_guard.ends_at()) => {
            return Err(session_over_error());
        }
        () = viewer_taken_over(viewer.as_ref()) => {
            return Err(gone_error());
        }
    };

    log_websocket_upgrade(client_response.status(), &uri);

    // poem drives the upgraded stream after this handler has returned, so the
    // request span is carried over explicitly; the database log layer keeps
    // only events that fall under a session span.
    let span = tracing::Span::current();
    let mut response = ws
        .on_upgrade(|socket| {
            async move {
                if let Some(viewer) = &mut viewer {
                    viewer.connected();
                }
                let (server_to_client, client_to_server) = pump_websockets(
                    CloseTooLarge::new(socket).split(),
                    CloseTooLarge::new(client).split(),
                    |msg| {
                        Box::pin(async {
                            tracing::debug!("Server: {}, {} bytes", variant_name(&msg), msg.len());
                            anyhow::Ok(msg)
                        })
                    },
                    |msg| {
                        Box::pin(async {
                            tracing::debug!("Client: {}, {} bytes", variant_name(&msg), msg.len());
                            anyhow::Ok(msg)
                        })
                    },
                );

                if let Err(error) = {
                    let mut server_to_client = tokio::spawn(server_to_client);
                    let mut client_to_server = tokio::spawn(client_to_server);

                    let (server_finished, pump_result): (
                        bool,
                        Option<Result<anyhow::Result<()>, tokio::task::JoinError>>,
                    ) = tokio::select! {
                        result = &mut server_to_client => {
                            (true, Some(result))
                        }
                        result = &mut client_to_server => {
                            (false, Some(result))
                        }
                        _ = close_rx.recv() => {
                            set_viewer_reason(&mut viewer, "revoked");
                            (false, None)
                        }
                        // The browser session ends a fixed time after its
                        // sign-in, and the socket with it.
                        () = keepalive_guard.session_ended() => {
                            set_viewer_reason(&mut viewer, "session_ended");
                            (false, None)
                        }
                        () = viewer_taken_over(viewer.as_ref()) => {
                            set_viewer_reason(&mut viewer, "taken_over");
                            (false, None)
                        }
                    };
                    if let Some(result) = &pump_result {
                        set_viewer_reason(&mut viewer, pump_end_reason(result));
                    }

                    match pump_result {
                        Some(result) if server_finished => {
                            client_to_server.abort();
                            let _ = client_to_server.await;
                            result.context("server-to-client WebSocket pump task failed")??;
                        }
                        Some(result) => {
                            server_to_client.abort();
                            let _ = server_to_client.await;
                            result.context("client-to-server WebSocket pump task failed")??;
                        }
                        None => {
                            debug!("Closing WebSocket stream after HTTP session ended");
                            server_to_client.abort();
                            client_to_server.abort();
                            let _ = server_to_client.await;
                            let _ = client_to_server.await;
                        }
                    }
                    debug!("Closing Websocket stream");

                    Ok::<_, anyhow::Error>(())
                } {
                    error!(?error, "Websocket stream error");
                }

                drop(keepalive_guard);
                // Both pumps have ended by now, so the slot frees only once
                // nothing of this socket is left.
                drop(viewer);

                Ok::<_, anyhow::Error>(())
            }
            .instrument(span)
        })
        .into_response();

    copy_client_response(&client_response, &mut response);
    rewrite_response(&mut response, &uri)?;
    Ok(response)
}

/// Resolves when a later socket of the same user takes the viewer's slot
/// over; never, for a socket with no viewer slot.
async fn viewer_taken_over(viewer: Option<&ViewerLease>) {
    match viewer {
        Some(viewer) => viewer.cancel().cancelled().await,
        None => std::future::pending().await,
    }
}

const fn set_viewer_reason(viewer: &mut Option<ViewerLease>, reason: &'static str) {
    if let Some(viewer) = viewer {
        viewer.set_reason(reason);
    }
}

/// How a pump task ended, as a viewer's disconnect reason.
const fn pump_end_reason(
    result: &Result<anyhow::Result<()>, tokio::task::JoinError>,
) -> &'static str {
    match result {
        Ok(Ok(())) => "closed",
        _ => "error",
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use warpgate_common::helpers::websocket::websocket_connect_failed;
    use warpgate_common::http_headers::X_WARPGATE_TICKET;
    use warpgate_common::{PostQuantumPolicy, Protocol, TargetOptions, UserId};

    use super::*;

    fn test_client() -> reqwest::Client {
        warpgate_tls::http_client_builder(
            false,
            warpgate_tls::TlsCryptoLevel::Normal,
            warpgate_tls::UnencryptedHttp::Allow,
        )
        .unwrap()
        .build()
        .unwrap()
    }

    /// A request to the target that never got an answer, to an address whose
    /// query carries `sentinel`.
    async fn failed_upstream_request(sentinel: &str) -> reqwest::Error {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let error = test_client()
            .get(format!("http://127.0.0.1:{port}/x?access_token={sentinel}"))
            .send()
            .await
            .unwrap_err();
        // The fixture carries the value, or the tests would prove nothing.
        assert!(format!("{error:?}").contains(sentinel));
        error
    }

    /// A failed request to the target is logged without the query of the
    /// address it was sent to, both by the request log and by the error
    /// renderer.
    #[tokio::test]
    async fn a_failed_upstream_request_is_logged_without_its_query() {
        use std::cell::RefCell;

        use warpgate_common_http::errors::render_error;
        use warpgate_common_http::logging::log_request_error;
        use warpgate_common_http::test_log::logged;

        const SENTINEL: &str = "q-sentinel-3b7e";
        let request_uri: Uri = "/x".parse().unwrap();

        let error = upstream_request_failed(failed_upstream_request(SENTINEL).await);
        let line = logged(|| {
            log_request_error(&http::Method::GET, &request_uri, None, &error);
        });
        assert!(line.contains("Request failed"), "{line}");
        assert!(!line.contains(SENTINEL), "{line}");

        // `logged` may run its closure more than once; each run renders one.
        let mut errors = Vec::new();
        for _ in 0..3 {
            errors.push(upstream_request_failed(
                failed_upstream_request(SENTINEL).await,
            ));
        }
        let errors = RefCell::new(errors);
        let line = logged(|| {
            if let Some(error) = errors.borrow_mut().pop() {
                render_error(error, &http::Method::GET, &request_uri, false);
            }
        });
        assert!(line.contains("internal error"), "{line}");
        assert!(!line.contains(SENTINEL), "{line}");
    }

    /// A target that refuses the WebSocket upgrade is reported, and logged, by
    /// its status alone: the headers and body of its answer are not.
    #[test]
    fn a_refused_websocket_upgrade_is_logged_by_its_status() {
        const COOKIE: &str = "sid-sentinel-8c2a";
        const LOCATION: &str = "loc-sentinel-5e91";
        let response = http::Response::builder()
            .status(StatusCode::FOUND)
            .header(http::header::SET_COOKIE, format!("sid={COOKIE}"))
            .header(http::header::LOCATION, format!("/login?next={LOCATION}"))
            .body(Some(b"body-sentinel-77d0".to_vec()))
            .unwrap();
        let error = websocket_connect_failed(tungstenite::Error::Http(Box::new(response)));
        assert_eq!(error.status(), StatusCode::BAD_GATEWAY);
        for logged in [
            format!("{error:?}"),
            format!("{error:#}"),
            error.to_string(),
        ] {
            assert!(logged.contains("302"), "{logged}");
            for secret in [COOKIE, LOCATION, "body-sentinel-77d0"] {
                assert!(!logged.contains(secret), "{logged}");
            }
        }
    }

    /// The line logged for a WebSocket upgrade shows the status, the path and
    /// the query keys, and never a query value or the target's credentials.
    #[test]
    fn a_websocket_upgrade_is_logged_without_query_values() {
        // Built from pieces so no line reads as a credential literal.
        let uri: Uri = concat!(
            "wss://",
            "user",
            ":",
            "pa55",
            "@",
            "app.example:8443/socket?access_token=s3cr3t&room=7"
        )
        .parse()
        .unwrap();
        let line = warpgate_common_http::test_log::logged(|| {
            log_websocket_upgrade(StatusCode::SWITCHING_PROTOCOLS, &uri);
        });
        assert!(
            line.contains(
                r#"101 "wss://app.example:8443/socket?access_token=redacted&room=redacted" - WebSocket"#
            ),
            "{line}"
        );
        for secret in ["s3cr3t", "pa55", "=7"] {
            assert!(!line.contains(secret), "{line}");
        }
    }

    /// A rewritten redirect's `Location` is logged without query values; one
    /// `http::Uri` does not accept is not logged.
    #[test]
    fn a_redirect_is_logged_without_query_values() {
        let value = HeaderValue::from_static("/cb?code=s3cr3t&state=x");
        assert_eq!(
            redirect_for_log(&value).as_deref(),
            Some("/cb?code=redacted&state=redacted")
        );
        let with_fragment = HeaderValue::from_static("/@warpgate#/login?next=s3cr3t");
        assert!(
            !redirect_for_log(&with_fragment)
                .unwrap_or_default()
                .contains("s3cr3t")
        );
        let not_an_address = HeaderValue::from_static("not an address?token=s3cr3t");
        assert_eq!(redirect_for_log(&not_an_address), None);
    }

    #[test]
    fn a_post_quantum_only_target_is_never_reached_over_plain_ws() {
        let request = Request::builder().uri(Uri::from_static("/socket")).finish();
        let websocket_uri = |tls: serde_json::Value, policy: &PostQuantumPolicy| {
            let options = serde_json::from_value(json!({"url": "http://app", "tls": tls})).unwrap();
            let TargetOptions::Http(options) = TargetOptions::Http(options).for_connection(policy)
            else {
                panic!("not an HTTP target")
            };
            construct_uri(&request, &options, true).unwrap().to_string()
        };
        let no_policy = PostQuantumPolicy::default();
        let http_targets = PostQuantumPolicy {
            targets: [Protocol::Http].into_iter().collect(),
            ..Default::default()
        };

        assert_eq!(
            websocket_uri(json!({"mode": "disabled"}), &no_policy),
            "ws://app/socket"
        );
        assert_eq!(
            websocket_uri(
                json!({"mode": "disabled", "crypto_level": "post_quantum_only"}),
                &no_policy
            ),
            "wss://app/socket"
        );
        assert_eq!(
            websocket_uri(json!({"mode": "disabled"}), &http_targets),
            "wss://app/socket"
        );
    }

    /// The header steps `proxy_normal_request` and `proxy_ws_inner` both run,
    /// in their order: the caller's headers, Warpgate's identity headers, the
    /// target's configured headers.
    async fn caller_then_configured<B: SomeRequestBuilder>(
        req: &Request,
        target: B,
        options: &TargetHTTPOptions,
    ) -> B {
        let target = copy_server_request(req, target).unwrap();
        let target = inject_own_headers(req, options, target).await.unwrap();
        rewrite_request(target, options).unwrap()
    }

    /// A target's configured header (a backend token, say) reaches the
    /// upstream exactly once with the configured value, whatever the caller
    /// sends under the same name: on the reqwest builder of the plain (and
    /// streamed) path and on the `http` builder of the websocket path.
    /// A configured value may be UTF-8; it goes to the target byte for byte.
    #[test]
    fn a_configured_header_value_may_be_utf_8() {
        let options: TargetHTTPOptions = serde_json::from_value(serde_json::json!({
            "url": "http://upstream.example/",
            "headers": {"X-Site": "caf\u{e9}"},
        }))
        .unwrap();
        let builder = rewrite_request(http::Request::builder(), &options).unwrap();
        let value = builder.headers_ref().unwrap().get("x-site").unwrap();
        assert_eq!(value.as_bytes(), "caf\u{e9}".as_bytes());
    }

    #[tokio::test]
    async fn a_configured_header_wins_once_over_the_callers_on_both_builders() {
        let client = test_client();
        let options: TargetHTTPOptions = serde_json::from_value(serde_json::json!({
            "url": "http://upstream.example/",
            "headers": {"X-Backend-Token": "configured"},
        }))
        .unwrap();
        let cases: &[&[(&str, &str)]] = &[
            &[],
            &[("X-Backend-Token", "forged")],
            &[("x-BACKEND-token", "forged")],
            &[
                ("X-Backend-Token", "forged"),
                ("x-backend-token", "forged-again"),
            ],
        ];
        for headers in cases {
            let mut builder = Request::builder();
            for (name, value) in *headers {
                builder = builder.header(*name, *value);
            }
            let mut req = builder.finish();
            // Positive control: poem's builder silently drops a header it
            // cannot parse.
            assert_eq!(req.headers().len(), headers.len(), "{headers:?}");
            // An anonymous browser session, as the session middleware gives
            // every proxied request.
            req.extensions_mut().insert(Session::default());

            let plain =
                caller_then_configured(&req, client.get("http://upstream.example/"), &options)
                    .await
                    .build()
                    .unwrap()
                    .headers()
                    .clone();
            let websocket = caller_then_configured(&req, http::request::Builder::new(), &options)
                .await
                .headers_ref()
                .unwrap()
                .clone();
            for (path, upstream) in [("plain", plain), ("websocket", websocket)] {
                let values: Vec<_> = upstream
                    .get_all("x-backend-token")
                    .iter()
                    .map(|value| value.to_str().unwrap().to_owned())
                    .collect();
                assert_eq!(
                    values,
                    ["configured"],
                    "{path} path, caller sent {headers:?}"
                );
            }
        }
    }

    const STATEMENT_TARGET: TargetId = TargetId(uuid::Uuid::from_u128(0x77));

    fn statement_key() -> ActiveStatementKey {
        ActiveStatementKey::from_seed(&[7u8; 32])
    }

    fn user_auth(name: &str) -> SessionAuthorization {
        SessionAuthorization::User {
            user_id: UserId(uuid::Uuid::from_u128(0xA11CE)),
            username: name.into(),
        }
    }

    fn statement_for(session: &Session, method: &str, path: &str) -> Option<StatementClaims> {
        let value = statement_header_value(
            session,
            &statement_key(),
            STATEMENT_TARGET,
            method,
            path,
            1000,
        )?;
        let value = value.to_str().unwrap().to_owned();
        let key = statement_key();
        let [version, kid, payload, sig] = value.split('.').collect::<Vec<_>>()[..] else {
            panic!("v1.kid.payload.sig");
        };
        assert_eq!((version, kid), ("v1", key.kid.as_str()));
        // The signature verifies over the bytes as sent.
        let sig: [u8; 64] = data_encoding::BASE64URL_NOPAD
            .decode(sig.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        ed25519_verify(
            &key,
            &warpgate_core::session_statement::signed_message(kid, payload),
            &sig,
        );
        let json = data_encoding::BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .unwrap();
        Some(serde_json::from_slice(&json).unwrap())
    }

    /// A target-host session of alice's on `target`, with an SSO stamp.
    fn bound_host_session(target: TargetId) -> Session {
        let session = Session::default();
        session.set_last_sso_at(time::OffsetDateTime::from_unix_timestamp(950).unwrap());
        session.set_bound_auth(crate::common::BoundSessionAuthorization {
            user_id: warpgate_common::UserId(uuid::Uuid::from_u128(0xA11CE)),
            username: "alice".into(),
            target_id: target,
            hostname: "vm.example.com".into(),
        });
        session
    }

    #[test]
    fn a_bound_host_session_gets_a_statement_with_the_bound_user_and_last_sso_at() {
        let session = bound_host_session(STATEMENT_TARGET);
        assert!(session.get_auth().is_none());
        let claims = statement_for(&session, "GET", "/").expect("a statement");
        assert_eq!(claims.name, "alice");
        assert_eq!(claims.sub, uuid::Uuid::from_u128(0xA11CE).to_string());
        assert_eq!(claims.last_sso_at, Some(950));
    }

    #[test]
    fn a_bound_host_session_gets_no_statement_for_another_target() {
        let other = TargetId(uuid::Uuid::from_u128(0x78));
        let session = bound_host_session(other);
        assert!(statement_for(&session, "GET", "/").is_none());
        assert!(
            statement_claims(&session, other, "GET", "/", 1000).is_some(),
            "control: the bound target itself gets one"
        );
    }

    fn ed25519_verify(key: &ActiveStatementKey, message: &[u8], sig: &[u8; 64]) {
        use ed25519_dalek::{Signature, Verifier};
        key.key
            .verifying_key()
            .verify(message, &Signature::from_bytes(sig))
            .expect("a valid signature");
    }

    /// A user session carries a `user` statement for this target, request and
    /// session; a password sign-in has `last_sso_at` null, an SSO stamp sets
    /// it. No sign-in time is in the statement.
    #[test]
    fn a_user_session_gets_a_user_statement() {
        let session = Session::default();
        session.set_auth(user_auth("alice"));
        let session_id = uuid::Uuid::from_u128(0xFEED);
        session.set(
            crate::session::SESSION_ID_SESSION_KEY,
            warpgate_common::UserSessionId(session_id),
        );

        let claims = statement_for(&session, "POST", "/a/b?c=1").unwrap();
        assert_eq!(claims.aud, STATEMENT_TARGET.to_string());
        assert_eq!(claims.sub, uuid::Uuid::from_u128(0xA11CE).to_string());
        assert_eq!(claims.name, "alice");
        assert_eq!(claims.auth, StatementAuth::User);
        assert_eq!(claims.last_sso_at, None);
        assert_eq!((claims.iat, claims.exp), (1000, 1030));
        assert_eq!((claims.m.as_str(), claims.p.as_str()), ("POST", "/a/b?c=1"));
        assert_eq!(claims.sh, Some(session_hash(session_id)));

        session.set_last_sso_at(time::OffsetDateTime::from_unix_timestamp(950).unwrap());
        let claims = statement_for(&session, "GET", "/").unwrap();
        assert_eq!(claims.last_sso_at, Some(950));
    }

    /// A session with no Warpgate session id has `sh` null.
    #[test]
    fn a_session_without_an_id_has_a_null_session_hash() {
        let session = Session::default();
        session.set_auth(user_auth("alice"));
        assert_eq!(statement_for(&session, "GET", "/").unwrap().sh, None);
    }

    /// A ticket session gets no statement, with or without a ticket id, and
    /// even when the browser session still holds a `last_sso_at` and an
    /// `auth_time` from an earlier sign-in (a same-user ticket spent on a user
    /// session once kept those stamps; the ticket middleware now clears them,
    /// and this holds either way).
    #[test]
    fn a_ticket_session_gets_no_statement() {
        let ticket_id = uuid::Uuid::from_u128(0x71C);
        let session = Session::default();
        session.set_last_sso_at(time::OffsetDateTime::from_unix_timestamp(950).unwrap());
        session.set("auth_time", 900u64);
        for ticket_id in [Some(ticket_id), None] {
            session.set_auth(SessionAuthorization::Ticket {
                user_id: UserId(uuid::Uuid::from_u128(0xA11CE)),
                username: "alice".into(),
                target_id: STATEMENT_TARGET,
                ticket_id,
            });
            assert!(statement_for(&session, "GET", "/").is_none());
        }
        // The same session as a user session does get one.
        session.set_auth(user_auth("alice"));
        assert!(statement_for(&session, "GET", "/").is_some());
    }

    /// What `session_statement` makes for `session` on a target bound to
    /// `bound_host`, under the base host `example.com`, with a key in hand.
    async fn session_statement_claims(
        session: &Session,
        bound_host: &str,
    ) -> Option<StatementClaims> {
        let mut options = keyed_options(None);
        options.external_host = Some(bound_host.into());
        let req = Request::builder()
            .uri(Uri::from_static("/page"))
            .extension(session.clone())
            .finish();
        let value = session_statement_with_key(
            &req,
            Some("example.com"),
            STATEMENT_TARGET,
            &options,
            &Uri::from_static("http://upstream.example/page"),
            true,
            async || Ok(Some(Box::new(statement_key()))),
        )
        .await
        .unwrap()?;
        let value = value.to_str().unwrap().to_owned();
        let payload = value.split('.').nth(2).expect("v1.kid.payload.sig");
        let json = data_encoding::BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .unwrap();
        Some(serde_json::from_slice(&json).unwrap())
    }

    /// `session_statement`, the function the proxy calls, for a signed-in
    /// session: a statement on a target bound to a host inside Warpgate's own,
    /// none on one bound outside it, and none for a session without a sign-in.
    #[tokio::test]
    async fn session_statement_covers_a_signed_in_session() {
        let session = Session::default();
        session.set_auth(user_auth("alice"));
        let claims = session_statement_claims(&session, "vm.example.com")
            .await
            .expect("a statement");
        assert_eq!(claims.name, "alice");
        assert_eq!(claims.aud, STATEMENT_TARGET.to_string());
        assert_eq!((claims.m.as_str(), claims.p.as_str()), ("GET", "/page"));
        assert!(
            session_statement_claims(&session, "vm.other.test")
                .await
                .is_none()
        );
        assert!(
            session_statement_claims(&Session::default(), "vm.example.com")
                .await
                .is_none()
        );
    }

    /// A request let in by a token is told nothing of the sign-out, which
    /// refuses it, whatever session it carries.
    #[tokio::test]
    async fn a_token_request_has_no_sign_out_scopes() {
        let ctx = warpgate_common_http::auth::UnauthenticatedRequestContext::new(
            crate::test_db::services(crate::test_db::memory_db().await).await,
        )
        .await;
        let mut options = make_options("http://upstream.example/");
        options.sign_out_return = Some("/signed-out".into());
        let session = Session::default();
        session.set_auth(user_auth("alice"));
        let mut req = Request::default();
        req.extensions_mut().insert(session);
        for (auth, expected) in [
            (
                RequestAuthorization::Session(user_auth("alice")),
                Some("gateway"),
            ),
            (
                RequestAuthorization::UserToken {
                    user_id: UserId(uuid::Uuid::from_u128(0xA11CE)),
                    username: "alice".into(),
                },
                None,
            ),
            (RequestAuthorization::AdminToken, None),
        ] {
            let builder = inject_sign_out_scopes(
                &req,
                &ctx.to_authenticated(auth),
                STATEMENT_TARGET,
                &options,
                http::Request::builder(),
            )
            .await
            .unwrap();
            let sent = builder
                .headers_ref()
                .unwrap()
                .get(&X_WARPGATE_SIGN_OUT)
                .map(|value| value.to_str().unwrap());
            assert_eq!(sent, expected);
        }
    }

    /// `session_statement`, the function the proxy calls, on a target bound
    /// to a host inside the base host and a session that holds only the
    /// bound authorization (the cross-host handoff): a statement naming the
    /// bound user, for that target.
    #[tokio::test]
    async fn session_statement_covers_a_target_reached_through_the_handoff() {
        let session = bound_host_session(STATEMENT_TARGET);
        assert!(session.get_auth().is_none());
        let claims = session_statement_claims(&session, "vm.example.com")
            .await
            .expect("a statement");
        assert_eq!(claims.name, "alice");
        assert_eq!(claims.aud, STATEMENT_TARGET.to_string());
        // A host outside the base host never gets one.
        assert!(
            session_statement_claims(&session, "vm.other.test")
                .await
                .is_none()
        );
    }

    /// The proxied request of a target-host session names its bound user to
    /// the target as a signed-in one, and nothing the caller sent under those
    /// names gets through. One with no sign-in names no one.
    #[tokio::test]
    async fn a_bound_host_session_names_its_user_to_the_target() {
        for (session, expected) in [
            (
                bound_host_session(STATEMENT_TARGET),
                ["alice", "user"].as_slice(),
            ),
            (Session::default(), [].as_slice()),
        ] {
            let mut req = Request::builder()
                .uri(Uri::from_static("/page"))
                .header("x-warpgate-username", "mallory")
                .header("x-warpgate-authentication-type", "ticket")
                .finish();
            req.extensions_mut().insert(session);
            let builder = copy_server_request(&req, http::Request::builder()).unwrap();
            let builder =
                inject_own_headers(&req, &make_options("http://upstream.example/"), builder)
                    .await
                    .unwrap();
            let headers = builder.headers_ref().unwrap();
            let sent: Vec<_> = ["x-warpgate-username", "x-warpgate-authentication-type"]
                .into_iter()
                .flat_map(|name| headers.get_all(name))
                .map(|value| value.to_str().unwrap())
                .collect();
            assert_eq!(sent, expected);
        }
    }

    /// A request carrying a ticket for the same user as its signed-in session
    /// replaces that session's authorization with the ticket's, so it gets no
    /// statement. Intended, and it fails closed: the request is no longer a
    /// user-authenticated one. Runs the real ticket middleware over a user
    /// session and asks `statement_header_value` what the request would carry.
    #[tokio::test]
    async fn a_same_user_ticket_on_a_user_session_downgrades_it_and_gets_no_statement() {
        use poem::session::{CookieConfig, ServerSession};
        use poem::test::TestClient;
        use poem::{Endpoint, EndpointExt, Route, get, handler};
        use sea_orm::ActiveModelTrait;
        use sea_orm::ActiveValue::Set;
        use warpgate_common::helpers::hash::hash_secret;
        use warpgate_common_http::auth::UnauthenticatedRequestContext;
        use warpgate_db_entities::Target::TargetKind;
        use warpgate_db_entities::{Target, Ticket};

        use crate::middleware::ticket::TicketMiddleware;
        use crate::session::SessionStore;
        use crate::test_db::{insert_user, memory_db, services};

        const SECRET: &str = "t1cket-for-downgrade-check";
        const HOST: &str = "vm.example.com:3000";
        let user_id = UserId(uuid::Uuid::from_u128(0xA11CE));

        let db = memory_db().await;
        insert_user(&db, user_id, "alice").await;
        let target_id = TargetId(uuid::Uuid::new_v4());
        Target::ActiveModel {
            id: Set(target_id),
            name: Set("bound".into()),
            description: Set(String::new()),
            kind: Set(TargetKind::Http),
            options: Set(serde_json::json!({
                "http": {"url": "http://h", "external_host": HOST}
            })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            provider: Set(None),
            creator_user_id: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        Ticket::ActiveModel {
            id: Set(uuid::Uuid::new_v4()),
            secret_hash: Set(hash_secret(SECRET)),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target_id),
            uses_left: Set(Some(2)),
            origin: Set(Ticket::TicketOrigin::AdminIssued),
            expiry: Set(None),
            created: Set(time::OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();

        /// What the request ran as and whether it would carry a statement.
        #[handler]
        fn report(session: &Session) -> String {
            let auth = match session.get_auth() {
                Some(SessionAuthorization::User { .. }) => "user",
                Some(SessionAuthorization::Ticket { .. }) => "ticket",
                None => "none",
            };
            let statement = statement_header_value(
                session,
                &statement_key(),
                STATEMENT_TARGET,
                "GET",
                "/",
                1000,
            )
            .is_some();
            let stamps =
                session.get_last_sso_at().is_some() || session.get::<u64>("auth_time").is_some();
            format!("{auth} statement={statement} stamps={stamps}")
        }

        async fn run(cli: &TestClient<impl Endpoint>, ticket: bool) -> String {
            let mut request = cli.get("/page").header("host", HOST);
            if ticket {
                request = request.query("warpgate-ticket", &SECRET);
            }
            let response = request.send().await;
            let status = response.0.status();
            let body = response.0.into_body().into_string().await.unwrap();
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }

        let services = services(db.clone()).await;
        services.config.lock().await.store.external_host = Some("warp.example.com".into());
        let ctx = UnauthenticatedRequestContext::new(services).await;
        let storage = crate::session_storage::SharedSessionStorage::new(db.clone());
        // Every request arrives on a session already signed in as alice,
        // set before the ticket middleware runs.
        let cli = TestClient::new(
            Route::new()
                .at("/*", get(report))
                .with(TicketMiddleware::new())
                .around(move |ep, req| async move {
                    req.extensions()
                        .get::<Session>()
                        .expect("session")
                        .set_auth(user_auth("alice"));
                    let session = req.extensions().get::<Session>().expect("session");
                    session
                        .set_last_sso_at(time::OffsetDateTime::from_unix_timestamp(950).unwrap());
                    session.set("auth_time", 900u64);
                    ep.call(req).await
                })
                .data(SessionStore::new())
                .data(ctx)
                .data(storage.clone())
                .with(ServerSession::new(CookieConfig::default(), storage)),
        );

        // Control: the user session alone gets a statement.
        assert_eq!(run(&cli, false).await, "user statement=true stamps=true");
        // The same user's ticket downgrades it to ticket auth: no statement,
        // and no `last_sso_at` or `auth_time` left in the session.
        assert_eq!(run(&cli, true).await, "ticket statement=false stamps=false");
    }

    /// The signed path is the one the request goes out with: reqwest (plain path) resolves
    /// dot segments (plain and percent-encoded), so the raw `/a/../b` would not match what upstream sees.
    #[test]
    fn the_signed_path_is_the_path_as_sent() {
        let client = test_client();
        for raw in [
            "http://upstream.example/a/../b?x=1",
            "http://upstream.example/a/./b",
            "http://upstream.example/a/%2e%2e/b",
            "http://upstream.example/a/%2E/b?q=1",
            "http://upstream.example/a/b/..?z=1",
            "http://upstream.example/..",
            "http://upstream.example/plain?y=2",
        ] {
            let uri: Uri = raw.parse().unwrap();
            let sent = client.get(uri.to_string()).build().unwrap();
            let sent = &sent.url()[url::Position::BeforePath..url::Position::AfterQuery];
            assert_eq!(upstream_path_and_query(&uri, true), sent, "{raw}");
        }
        let uri: Uri = "http://upstream.example/a/../b?x=1".parse().unwrap();
        assert_eq!(upstream_path_and_query(&uri, true), "/b?x=1");
        // The WebSocket path sends the address as it is.
        assert_eq!(upstream_path_and_query(&uri, false), "/a/../b?x=1");
    }

    /// No session, and a session that names no one, get no statement.
    #[test]
    fn an_anonymous_session_gets_no_statement() {
        assert!(statement_for(&Session::default(), "GET", "/").is_none());
        let throwaway = Session::default();
        throwaway.set_auth(SessionAuthorization::Ticket {
            user_id: UserId(uuid::Uuid::nil()),
            username: "nobody".into(),
            target_id: STATEMENT_TARGET,
            ticket_id: None,
        });
        assert!(statement_for(&throwaway, "GET", "/").is_none());
    }

    /// The statement is the last header step on both builders: it replaces a
    /// caller's copy and a configured one, and upstream sees exactly one,
    /// Warpgate's. With no statement, nothing is added.
    #[tokio::test]
    async fn the_statement_is_set_last_with_one_copy_on_both_builders() {
        let client = test_client();
        let options: TargetHTTPOptions = serde_json::from_value(serde_json::json!({
            "url": "http://upstream.example/",
            "headers": {STATEMENT_HEADER: "configured"},
        }))
        .unwrap();
        let session = Session::default();
        session.set_auth(user_auth("alice"));
        let statement = statement_header_value(
            &session,
            &statement_key(),
            STATEMENT_TARGET,
            "GET",
            "/",
            1000,
        );
        assert!(statement.is_some());
        let expected = statement.as_ref().unwrap().to_str().unwrap().to_owned();

        // A client's copy never reaches the builders: the `x-warpgate-` prefix
        // is dropped when the caller's headers are copied.
        let mut req = Request::builder()
            .header(STATEMENT_HEADER, "forged")
            .header("X-Warpgate-Session-Freshness", "forged-again")
            .finish();
        req.extensions_mut().insert(session);

        let plain =
            caller_then_configured(&req, client.get("http://upstream.example/"), &options).await;
        let plain = apply_session_statement(plain, statement.clone())
            .build()
            .unwrap()
            .headers()
            .clone();
        let websocket = caller_then_configured(&req, http::request::Builder::new(), &options).await;
        let websocket = apply_session_statement(websocket, statement)
            .headers_ref()
            .unwrap()
            .clone();
        for (path, upstream) in [("plain", plain), ("websocket", websocket)] {
            let values: Vec<_> = upstream
                .get_all(STATEMENT_HEADER)
                .iter()
                .map(|value| value.to_str().unwrap().to_owned())
                .collect();
            assert_eq!(values, std::slice::from_ref(&expected), "{path} path");
        }

        // No statement: the configured header is left as configured and the
        // step adds nothing.
        let untouched = apply_session_statement(http::request::Builder::new(), None);
        assert!(
            untouched
                .headers_ref()
                .is_none_or(http::HeaderMap::is_empty)
        );
    }

    /// The header steps both proxy paths run, in their order, for `session`
    /// on a target with `options`: the caller's headers, Warpgate's identity
    /// headers, the configured headers, then the session statement as
    /// `gated_statement_header_value` (the gate `session_statement` calls)
    /// makes it (key `statement_key()`), with `BASE_HOST` as Warpgate's own
    /// host. Returns the upstream headers of the plain and the WebSocket
    /// builder.
    async fn proxy_header_steps(
        session: Session,
        options: &TargetHTTPOptions,
        caller: &[(&str, &str)],
    ) -> [http::HeaderMap; 2] {
        proxy_header_steps_for_base(session, options, caller, Some(BASE_HOST)).await
    }

    /// [`proxy_header_steps`] with Warpgate's own host given (`None`: it
    /// cannot be determined).
    async fn proxy_header_steps_for_base(
        session: Session,
        options: &TargetHTTPOptions,
        caller: &[(&str, &str)],
        base_host: Option<&str>,
    ) -> [http::HeaderMap; 2] {
        let mut builder = Request::builder();
        for (name, value) in caller {
            builder = builder.header(*name, *value);
        }
        let mut req = builder.finish();
        req.extensions_mut().insert(session);
        let statement = {
            let session = <&Session>::from_request_without_body(&req).await.unwrap();
            gated_statement_header_value(
                session,
                options,
                base_host,
                &statement_key(),
                STATEMENT_TARGET,
                "GET",
                "/",
                1000,
            )
        };
        let client = test_client();
        let plain =
            caller_then_configured(&req, client.get("http://upstream.example/"), options).await;
        let plain = apply_session_statement(plain, statement.clone())
            .build()
            .unwrap()
            .headers()
            .clone();
        let websocket = caller_then_configured(&req, http::request::Builder::new(), options).await;
        let websocket = apply_session_statement(websocket, statement)
            .headers_ref()
            .unwrap()
            .clone();
        [plain, websocket]
    }

    fn keyed_options(configured: Option<&str>) -> TargetHTTPOptions {
        serde_json::from_value(serde_json::json!({
            "url": "http://upstream.example/",
            "signed_statement": true,
            "headers": configured.map_or_else(
                || serde_json::json!({}),
                |value| serde_json::json!({STATEMENT_HEADER: value}),
            ),
        }))
        .unwrap()
    }

    fn statement_values(headers: &http::HeaderMap) -> Vec<String> {
        headers
            .get_all(STATEMENT_HEADER)
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect()
    }

    /// A target whose configured headers are `headers`.
    fn options_with_headers(headers: &[(&str, &str)]) -> TargetHTTPOptions {
        let mut options = make_options("http://upstream.example/");
        options.headers = headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        options
    }

    fn ticket_session() -> Session {
        let session = Session::default();
        session.set_auth(SessionAuthorization::Ticket {
            user_id: UserId(uuid::Uuid::from_u128(0xA11CE)),
            username: "alice".into(),
            target_id: STATEMENT_TARGET,
            ticket_id: Some(uuid::Uuid::from_u128(0x71C)),
        });
        session
    }

    /// Asserts the username and authentication type sent upstream, each as
    /// the list of its values, on the plain and on the WebSocket builder.
    async fn assert_identity_sent(
        session: Session,
        configured: &[(&str, &str)],
        caller: &[(&str, &str)],
        usernames: &[&str],
        types: &[&str],
    ) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let options = options_with_headers(configured);
        let [plain, websocket] = proxy_header_steps(session, &options, caller).await;
        for (path, upstream) in [("plain", plain), ("websocket", websocket)] {
            let values = |name: &HeaderName| {
                upstream
                    .get_all(name)
                    .iter()
                    .map(|value| value.to_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            };
            let case = format!("{path}, configured {configured:?}, caller sent {caller:?}");
            assert_eq!(values(&X_WARPGATE_USERNAME), usernames, "{case}");
            assert_eq!(values(&X_WARPGATE_AUTHENTICATION_TYPE), types, "{case}");
            // No other spelling of a Warpgate header is sent either.
            assert_eq!(
                upstream
                    .keys()
                    .filter(|name| name.as_str().replace('_', "-").starts_with("x-warpgate-"))
                    .count(),
                usernames.len() + types.len(),
                "{case}"
            );
        }
    }

    /// A ticket's user is named to a target configured with a non-empty
    /// backend token, in any letter case of the header's name.
    #[tokio::test]
    async fn a_ticket_user_is_named_to_a_target_with_a_backend_token() {
        for name in [
            "X-Cove-Backend-Token",
            "x-cove-backend-token",
            "X-COVE-backend-TOKEN",
        ] {
            assert_identity_sent(
                ticket_session(),
                &[(name, "configured")],
                &[],
                &["alice"],
                &["ticket"],
            )
            .await;
        }
    }

    /// Any other target is sent a ticket session's type and no name: with no
    /// configured headers, with others only, or with an empty backend token.
    #[tokio::test]
    async fn a_ticket_user_is_not_named_to_a_target_without_a_backend_token() {
        let cases: &[&[(&str, &str)]] = &[
            &[],
            &[("X-Backend-Token", "configured")],
            &[("X-Cove-Backend-Token", "")],
            &[("X-Cove-Backend-Token", " ")],
            &[
                ("X-Cove-Backend-Token", "configured"),
                ("x-cove-backend-token", ""),
            ],
        ];
        for configured in cases {
            assert_identity_sent(ticket_session(), configured, &[], &[], &["ticket"]).await;
        }
    }

    /// A signed-in user is named to every target, on a session of their own
    /// and on a target-host session from the handoff.
    #[tokio::test]
    async fn a_signed_in_user_is_named_with_or_without_a_backend_token() {
        let configured: &[&[(&str, &str)]] = &[&[], &[("X-Cove-Backend-Token", "configured")]];
        for configured in configured {
            let user = Session::default();
            user.set_auth(user_auth("alice"));
            for session in [user, bound_host_session(STATEMENT_TARGET)] {
                assert_identity_sent(session, configured, &[], &["alice"], &["user"]).await;
            }
        }
    }

    /// Nothing the caller sends gives a ticket session a name on a target
    /// without a backend token: not a name or type of their own, in any
    /// spelling, and not a backend token.
    #[tokio::test]
    async fn a_caller_cannot_add_a_name_to_a_ticket_session() {
        let cases: &[&[(&str, &str)]] = &[
            &[("X-Warpgate-Username", "mallory")],
            &[("x-WARPGATE-username", "mallory")],
            &[("X_Warpgate_Username", "mallory")],
            &[
                ("X-Warpgate-Username", "mallory"),
                ("x-warpgate-username", "admin"),
                ("X-Warpgate-Authentication-Type", "user"),
            ],
            &[("X-Cove-Backend-Token", "forged")],
            &[
                ("X-Cove-Backend-Token", "forged"),
                ("X-Warpgate-Username", "mallory"),
            ],
        ];
        for caller in cases {
            assert_identity_sent(ticket_session(), &[], caller, &[], &["ticket"]).await;
        }
    }

    /// A session made from a ticket, against a keyed target, sends no
    /// statement upstream through the proxy header steps, whatever the caller
    /// sent; the same steps for a user session send exactly one.
    #[tokio::test]
    async fn a_ticket_session_sends_no_statement_through_the_proxy_steps() {
        let caller = [(STATEMENT_HEADER, "forged")];
        for ticket_id in [None, Some(uuid::Uuid::from_u128(0x71C))] {
            let session = Session::default();
            session.set_auth(SessionAuthorization::Ticket {
                user_id: UserId(uuid::Uuid::from_u128(0xA11CE)),
                username: "alice".into(),
                target_id: STATEMENT_TARGET,
                ticket_id,
            });
            for upstream in proxy_header_steps(session, &keyed_options(None), &caller).await {
                assert!(statement_values(&upstream).is_empty(), "{ticket_id:?}");
            }
        }

        let session = Session::default();
        session.set_auth(user_auth("alice"));
        for upstream in proxy_header_steps(session, &keyed_options(None), &caller).await {
            let values = statement_values(&upstream);
            assert_eq!(values.len(), 1);
            assert_ne!(values.first().map(String::as_str), Some("forged"));
        }
    }

    /// The throwaway session of an anonymous visitor to a public target: a
    /// keyed target gets no statement and no identity header, whatever the
    /// caller sent.
    #[tokio::test]
    async fn the_public_session_sends_no_statement_through_the_proxy_steps() {
        let session = Session::default();
        session.set_auth(crate::public_target::public_session_authorization(
            STATEMENT_TARGET,
        ));
        let caller = [
            (STATEMENT_HEADER, "forged"),
            ("X-Warpgate-Username", "mallory"),
        ];
        for upstream in proxy_header_steps(session, &keyed_options(None), &caller).await {
            assert!(statement_values(&upstream).is_empty());
            assert!(!upstream.contains_key(X_WARPGATE_USERNAME.clone()));
            assert!(!upstream.contains_key(X_WARPGATE_AUTHENTICATION_TYPE.clone()));
        }
    }

    const BASE_HOST: &str = "warp.example.com";

    /// A target bound to a host inside Warpgate's own host (the session cookie
    /// domain) gets a statement; one bound outside it, or with Warpgate's own
    /// host unknown, gets none and a configured header of that name is still
    /// stripped. An empty `external_host` binds nothing, so it still gets one.
    #[tokio::test]
    async fn a_bound_host_gets_a_statement_only_inside_warpgates_own_host() {
        let session = Session::default();
        session.set_auth(user_auth("alice"));
        let cases = [
            ("warp.example.com", Some(BASE_HOST), true),
            ("app.warp.example.com:8443", Some(BASE_HOST), true),
            ("vm.example.test", Some(BASE_HOST), false),
            ("evilwarp.example.com", Some(BASE_HOST), false),
            ("warp.example.com.evil.test", Some(BASE_HOST), false),
            ("app.warp.example.com", None, false),
            ("app.warp.example.com", Some(""), false),
        ];
        for (bound, base, signed) in cases {
            let mut options = keyed_options(Some("configured"));
            options.external_host = Some(bound.into());
            assert_eq!(signs_statement(&options, base), signed, "{bound} {base:?}");
            for upstream in proxy_header_steps_for_base(session.clone(), &options, &[], base).await
            {
                let values = statement_values(&upstream);
                assert_eq!(values.len(), usize::from(signed), "{bound} {base:?}");
                assert_ne!(values.first().map(String::as_str), Some("configured"));
            }
        }
        for unbound in [None, Some(String::new())] {
            let mut options = keyed_options(None);
            options.external_host = unbound;
            for base in [Some(BASE_HOST), None] {
                assert!(signs_statement(&options, base));
            }
            for upstream in proxy_header_steps(session.clone(), &options, &[]).await {
                assert_eq!(statement_values(&upstream).len(), 1);
            }
        }
    }

    /// Two identical requests give statements that differ only in `jti`, and
    /// the `jti` is 16 bytes.
    #[test]
    fn identical_requests_differ_only_in_jti() {
        let session = Session::default();
        session.set_auth(user_auth("alice"));
        let first = statement_for(&session, "POST", "/a?b=1").unwrap();
        let second = statement_for(&session, "POST", "/a?b=1").unwrap();
        assert_ne!(first.jti, second.jti);
        for claims in [&first, &second] {
            let jti = data_encoding::BASE64URL_NOPAD
                .decode(claims.jti.as_bytes())
                .unwrap();
            assert_eq!(jti.len(), 16);
        }
        let mut same = second.clone();
        same.jti = first.jti.clone();
        assert!(same == first, "everything but jti is equal");
    }

    /// The emitted payload has exactly the 11 keys, none repeated;
    /// `last_sso_at` and `sh` are the only ones that may be null.
    #[test]
    fn the_emitted_payload_has_exactly_the_eleven_keys() {
        let key = statement_key();
        for with_optionals in [true, false] {
            let session = Session::default();
            session.set_auth(user_auth("alice"));
            if with_optionals {
                session.set_last_sso_at(time::OffsetDateTime::from_unix_timestamp(950).unwrap());
                session.set(
                    crate::session::SESSION_ID_SESSION_KEY,
                    warpgate_common::UserSessionId(uuid::Uuid::from_u128(0xFEED)),
                );
            }
            let value =
                statement_header_value(&session, &key, STATEMENT_TARGET, "GET", "/", 1000).unwrap();
            let payload = value
                .to_str()
                .unwrap()
                .split('.')
                .nth(2)
                .unwrap()
                .to_owned();
            let json = String::from_utf8(
                data_encoding::BASE64URL_NOPAD
                    .decode(payload.as_bytes())
                    .unwrap(),
            )
            .unwrap();
            let object: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&json).unwrap();
            // The map sorts its keys; the field order is pinned by the core
            // vector test.
            let mut expected = [
                "aud",
                "sub",
                "name",
                "auth",
                "last_sso_at",
                "iat",
                "exp",
                "jti",
                "m",
                "p",
                "sh",
            ];
            expected.sort_unstable();
            assert_eq!(
                object.keys().map(String::as_str).collect::<Vec<_>>(),
                expected,
                "{json}"
            );
            // Each key once: the serialized text has as many quoted-key
            // colons as the map has keys.
            for name in object.keys() {
                assert_eq!(json.matches(&format!("\"{name}\":")).count(), 1, "{json}");
            }
            for (name, value) in &object {
                if value.is_null() {
                    assert!(matches!(name.as_str(), "last_sso_at" | "sh"), "{json}");
                }
            }
            assert_eq!(object.get("auth"), Some(&serde_json::json!("user")));
        }
    }

    /// On a keyed target a configured `x-warpgate-session-freshness` header
    /// never reaches upstream when no statement is made (a ticket session, no
    /// session), as a caller's copy never does; a statement replaces it
    /// when one is made. A target with the statement off keeps its
    /// configured header.
    #[tokio::test]
    async fn a_configured_statement_header_is_stripped_on_a_keyed_target() {
        let ticket = Session::default();
        ticket.set_auth(SessionAuthorization::Ticket {
            user_id: UserId(uuid::Uuid::from_u128(0xA11CE)),
            username: "alice".into(),
            target_id: STATEMENT_TARGET,
            ticket_id: None,
        });
        for session in [ticket, Session::default()] {
            let options = keyed_options(Some("configured"));
            for upstream in proxy_header_steps(session.clone(), &options, &[]).await {
                assert!(statement_values(&upstream).is_empty());
            }
        }

        let user = Session::default();
        user.set_auth(user_auth("alice"));
        for upstream in proxy_header_steps(user, &keyed_options(Some("configured")), &[]).await {
            let values = statement_values(&upstream);
            assert_eq!(values.len(), 1);
            assert_ne!(values.first().map(String::as_str), Some("configured"));
        }

        let mut unkeyed = keyed_options(Some("configured"));
        unkeyed.signed_statement = false;
        for upstream in proxy_header_steps(Session::default(), &unkeyed, &[]).await {
            assert_eq!(statement_values(&upstream), ["configured"]);
        }
    }

    fn caller_then_url_credentials<B: SomeRequestBuilder>(
        req: &Request,
        target: B,
        options: &TargetHTTPOptions,
        authorization_header: Option<HeaderValue>,
    ) -> B {
        let target = copy_server_request(req, target).unwrap();
        let target = rewrite_request(target, options).unwrap();
        apply_url_credentials(target, authorization_header)
    }

    /// A target URL's embedded credentials replace, rather than append to, a
    /// caller's own Authorization header, whatever the caller sends under
    /// that name: on the reqwest builder of the plain (and streamed) path and
    /// on the `http` builder of the websocket path.
    #[test]
    fn url_credentials_replace_the_callers_authorization_on_both_builders() {
        let client = test_client();
        // Built from pieces so no line reads as a credential literal.
        let options = make_options(concat!(
            "http://",
            "configured",
            ":",
            "sekrit",
            "@upstream.example/"
        ));
        let uri = Uri::try_from(options.url.clone()).unwrap();
        let (authorization_header, uri) = extract_basic_auth(uri).unwrap();
        let authorization_header =
            authorization_header.expect("the configured URL carries credentials");

        let cases: &[&[(&str, &str)]] = &[
            &[],
            &[("Authorization", "Bearer forged")],
            &[("authorization", "Bearer forged")],
            &[("Authorization", "Warpgate forged")],
            &[
                ("Authorization", "warpgate forged"),
                ("Authorization", "Bearer forged"),
            ],
        ];
        for headers in cases {
            let mut builder = Request::builder();
            for (name, value) in *headers {
                builder = builder.header(*name, *value);
            }
            let req = builder.finish();
            // Positive control: poem's builder silently drops a header it
            // cannot parse.
            assert_eq!(req.headers().len(), headers.len(), "{headers:?}");

            let plain = caller_then_url_credentials(
                &req,
                client.request(reqwest::Method::GET, uri.to_string()),
                &options,
                Some(authorization_header.clone()),
            )
            .build()
            .unwrap()
            .headers()
            .clone();
            let websocket = caller_then_url_credentials(
                &req,
                http::request::Builder::new(),
                &options,
                Some(authorization_header.clone()),
            )
            .headers_ref()
            .unwrap()
            .clone();

            for (path, upstream) in [("plain", plain), ("websocket", websocket)] {
                let values: Vec<_> = upstream
                    .get_all(http::header::AUTHORIZATION)
                    .iter()
                    .map(|value| value.to_str().unwrap().to_owned())
                    .collect();
                assert_eq!(
                    values,
                    [authorization_header.to_str().unwrap()],
                    "{path} path, caller sent {headers:?}"
                );
            }
        }
    }

    /// The values of the `name` header the upstream receives for a caller who
    /// sent `headers` (raw bytes, so a value that is not valid text can be
    /// sent), on the reqwest builder of the plain (and streamed) path and on
    /// the `http` builder of the websocket path. A value the upstream got that
    /// is not valid text is reported as its lossy form, so a leak is still
    /// visible.
    fn upstream_values(
        name: &http::header::HeaderName,
        headers: &[(&str, &[u8])],
    ) -> [(&'static str, Vec<String>); 2] {
        let client = test_client();
        let mut builder = Request::builder();
        for (header, value) in headers {
            builder = builder.header(*header, HeaderValue::from_bytes(value).unwrap());
        }
        let req = builder.finish();
        // Positive control: poem's builder silently drops a header it cannot
        // parse.
        assert_eq!(req.headers().len(), headers.len(), "{headers:?}");

        let plain = copy_server_request(&req, client.get("http://upstream.example/"))
            .unwrap()
            .build()
            .unwrap()
            .headers()
            .clone();
        let websocket = copy_server_request(&req, http::request::Builder::new())
            .unwrap()
            .headers_ref()
            .unwrap()
            .clone();
        [("plain", plain), ("websocket", websocket)].map(|(path, upstream)| {
            let values = upstream
                .get_all(name)
                .iter()
                .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
                .collect();
            (path, values)
        })
    }

    /// The `Authorization` values the upstream receives for a caller who sent
    /// `headers`.
    fn upstream_authorization(headers: &[(&str, &str)]) -> [(&'static str, Vec<String>); 2] {
        let raw: Vec<(&str, &[u8])> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_bytes()))
            .collect();
        upstream_values(&http::header::AUTHORIZATION, &raw)
    }

    /// A Warpgate ticket sent as `Authorization: Warpgate <ticket>` is spent
    /// by Warpgate and never reaches the upstream, whatever the case of the
    /// scheme or of the header name, on both builders.
    #[test]
    fn a_warpgate_ticket_in_authorization_never_reaches_the_upstream() {
        for headers in [
            &[("Authorization", "Warpgate ticket-secret")][..],
            &[("authorization", "Warpgate ticket-secret")],
            &[("Authorization", "warpgate ticket-secret")],
            &[("Authorization", "WARPGATE ticket-secret")],
            &[("Authorization", "wArPgAtE ticket-secret")],
            &[
                ("Authorization", "Warpgate ticket-secret"),
                ("authorization", "warpgate another-secret"),
            ],
        ] {
            for (path, values) in upstream_authorization(headers) {
                assert_eq!(
                    values,
                    Vec::<String>::new(),
                    "{path} path, caller sent {headers:?}"
                );
            }
        }
    }

    /// Any other scheme is the target's own and reaches the upstream exactly
    /// as the caller sent it, including one that merely starts with, or
    /// carries, the word `Warpgate`.
    #[test]
    fn other_authorization_schemes_reach_the_upstream_unchanged() {
        for value in [
            "Bearer x",
            "Basic dXNlcjpwYXNz",
            "Bearer Warpgate",
            "WarpgateX ticket-secret",
        ] {
            for (path, values) in upstream_authorization(&[("Authorization", value)]) {
                assert_eq!(values, [value], "{path} path, caller sent {value:?}");
            }
        }
    }

    /// Next to another scheme, only the Warpgate ticket is dropped: the
    /// target's own credential still reaches it.
    #[test]
    fn only_the_warpgate_ticket_is_dropped_next_to_another_scheme() {
        let headers = [
            ("Authorization", "Warpgate ticket-secret"),
            ("Authorization", "Bearer x"),
        ];
        for (path, values) in upstream_authorization(&headers) {
            assert_eq!(values, ["Bearer x"], "{path} path, caller sent {headers:?}");
        }
    }

    /// A page opened with a ticket in its address sends that address as the
    /// `Referer` of the requests it makes; the upstream receives the address
    /// without the ticket, with the other parameters in their order and
    /// encoding and the fragment kept, on both builders.
    #[test]
    fn a_ticket_in_the_referer_never_reaches_the_upstream() {
        for (sent, expected) in [
            (
                "https://app.example/page?warpgate-ticket=secret",
                "https://app.example/page",
            ),
            (
                "https://app.example/page?a=1&warpgate-ticket=secret&b=two%20words#frag",
                "https://app.example/page?a=1&b=two%20words#frag",
            ),
            (
                "https://app.example/page?warpgate-ticket=secret#frag",
                "https://app.example/page#frag",
            ),
            (
                "https://app.example/?warpgate-ticket=one&x=1&warpgate-ticket=two",
                "https://app.example/?x=1",
            ),
            (
                "https://app.example/?warpgate%2Dticket=secret&x=1",
                "https://app.example/?x=1",
            ),
        ] {
            for header in ["Referer", "referer"] {
                for (path, values) in
                    upstream_values(&http::header::REFERER, &[(header, sent.as_bytes())])
                {
                    assert_eq!(values, [expected], "{path} path, caller sent {sent:?}");
                }
            }
        }
    }

    /// A `Referer` without a ticket parameter reaches the upstream exactly as
    /// the caller sent it, including one that only mentions the name in a
    /// value, a fragment or a longer key, on both builders.
    #[test]
    fn a_referer_without_a_ticket_reaches_the_upstream_unchanged() {
        for sent in [
            "https://app.example/page",
            "https://app.example/page?a=1&b=two%20words#frag",
            "https://app.example/page?q=warpgate-ticket",
            "https://app.example/page?not-warpgate-ticket=1&warpgate-tickets=2",
            "https://app.example/page?warpgate-target=app",
            "https://app.example/page#warpgate-ticket=secret",
        ] {
            for (path, values) in
                upstream_values(&http::header::REFERER, &[("Referer", sent.as_bytes())])
            {
                assert_eq!(values, [sent], "{path} path, caller sent {sent:?}");
            }
        }
    }

    /// A doubled space after the `Warpgate` scheme is still the Warpgate
    /// scheme and is dropped from `Authorization`; other schemes in
    /// `Authorization` are forwarded, and the two headers are filtered
    /// independently.
    #[test]
    fn authorization_schemes_other_than_warpgate_reach_the_upstream() {
        for value in ["Basic dXNlcjpwYXNz", "Bearer x", "WarpgateX ticket-secret"] {
            for (path, values) in upstream_values(
                &http::header::AUTHORIZATION,
                &[("Authorization", value.as_bytes())],
            ) {
                assert_eq!(values, [value], "{path} path, caller sent {value:?}");
            }
        }
        let mixed: &[(&str, &[u8])] = &[
            ("Authorization", &b"Warpgate  ticket-secret"[..]),
            ("Authorization", &b"Basic dXNlcjpwYXNz"[..]),
            ("Proxy-Authorization", &b"Bearer x"[..]),
        ];
        for (path, values) in upstream_values(&http::header::AUTHORIZATION, mixed) {
            assert_eq!(values, ["Basic dXNlcjpwYXNz"], "{path} path");
        }
        for (path, values) in upstream_values(&http::header::PROXY_AUTHORIZATION, mixed) {
            assert_eq!(values, Vec::<String>::new(), "{path} path");
        }
    }

    /// The edges of "the scheme is Warpgate": a tab as the separator, a bare
    /// scheme with no ticket, and leading whitespace are all the Warpgate
    /// scheme (dropped), on both headers; a value that is not valid text is
    /// dropped rather than forwarded on a guess, whatever its scheme.
    #[test]
    fn the_warpgate_scheme_is_read_the_same_way_at_its_edges() {
        let dropped: &[&[u8]] = &[
            b"Warpgate\tticket-secret",
            b"Warpgate",
            b" Warpgate ticket-secret",
            b"\tWarpgate ticket-secret",
            b"Warpgate \xff",
            b"Bearer \xff",
        ];
        for name in [
            http::header::AUTHORIZATION,
            http::header::PROXY_AUTHORIZATION,
        ] {
            for &value in dropped {
                for (path, values) in upstream_values(&name, &[(name.as_str(), value)]) {
                    assert_eq!(
                        values,
                        Vec::<String>::new(),
                        "{path} path, {name} was {value:?}"
                    );
                }
            }
        }
    }

    /// `Proxy-Authorization` is a hop-by-hop header: it is never forwarded to
    /// the upstream, in any scheme, case of the scheme or case of the header
    /// name, on both builders.
    #[test]
    fn proxy_authorization_never_reaches_the_upstream() {
        for headers in [
            &[("Proxy-Authorization", "Warpgate ticket-secret")][..],
            &[("proxy-authorization", "Warpgate ticket-secret")],
            &[("Proxy-Authorization", "warpgate ticket-secret")],
            &[("Proxy-Authorization", "WARPGATE ticket-secret")],
            &[("Proxy-Authorization", "Warpgate  ticket-secret")],
            &[("Proxy-Authorization", "Basic dXNlcjpwYXNz")],
            &[("Proxy-Authorization", "Bearer x")],
            &[
                ("Proxy-Authorization", "Warpgate ticket-secret"),
                ("proxy-authorization", "Basic dXNlcjpwYXNz"),
            ],
        ] {
            let raw: Vec<(&str, &[u8])> = headers
                .iter()
                .map(|(name, value)| (*name, value.as_bytes()))
                .collect();
            for (path, values) in upstream_values(&http::header::PROXY_AUTHORIZATION, &raw) {
                assert_eq!(
                    values,
                    Vec::<String>::new(),
                    "{path} path, caller sent {headers:?}"
                );
            }
        }
    }

    /// Hop-by-hop headers, and the headers a `Connection` header lists, are
    /// not forwarded to the upstream; other headers are.
    #[test]
    fn hop_by_hop_headers_are_not_forwarded_to_the_upstream() {
        let raw: &[(&str, &[u8])] = &[
            ("TE", b"trailers"),
            ("Keep-Alive", b"timeout=5"),
            ("Transfer-Encoding", b"chunked"),
            ("Trailer", b"Expires"),
            ("Proxy-Connection", b"keep-alive"),
            ("Connection", b"close, X-Private"),
            ("X-Private", b"1"),
            ("X-Kept", b"2"),
        ];
        for name in [
            "te",
            "keep-alive",
            "transfer-encoding",
            "trailer",
            "proxy-connection",
            "x-private",
        ] {
            let name = http::header::HeaderName::from_static(name);
            for (path, values) in upstream_values(&name, raw) {
                assert_eq!(values, Vec::<String>::new(), "{path} path, {name}");
            }
        }
        let kept = http::header::HeaderName::from_static("x-kept");
        for (path, values) in upstream_values(&kept, raw) {
            assert_eq!(values, ["2"], "{path} path");
        }
    }

    /// When the caller sent `Transfer-Encoding`, its `Content-Length` is not
    /// forwarded either (RFC 9112 section 6.1); without `Transfer-Encoding`
    /// the `Content-Length` is forwarded.
    #[test]
    fn content_length_is_not_forwarded_with_transfer_encoding() {
        let both: &[(&str, &[u8])] = &[("Transfer-Encoding", b"chunked"), ("Content-Length", b"5")];
        for (path, values) in upstream_values(&http::header::CONTENT_LENGTH, both) {
            assert_eq!(values, Vec::<String>::new(), "{path} path");
        }
        let only_length: &[(&str, &[u8])] = &[("Content-Length", b"5")];
        for (path, values) in upstream_values(&http::header::CONTENT_LENGTH, only_length) {
            assert_eq!(values, ["5"], "{path} path");
        }
    }

    /// The same rule applies to a response going back to the client.
    #[test]
    fn content_length_is_not_copied_to_the_client_with_transfer_encoding() {
        let copy = |builder: http::response::Builder| {
            let mut response: Response = "".into();
            copy_client_response(&builder.body(()).unwrap(), &mut response);
            response
        };
        let response = copy(
            http::Response::builder()
                .header("Transfer-Encoding", "chunked")
                .header("Content-Length", "5"),
        );
        assert!(!response.headers().contains_key("content-length"));
        assert!(!response.headers().contains_key("transfer-encoding"));
        let response = copy(http::Response::builder().header("Content-Length", "5"));
        assert_eq!(response.headers().get("content-length").unwrap(), "5");
    }

    /// A WebSocket request sets its own `Connection: Upgrade` and
    /// `Upgrade: websocket` before the caller's headers are copied. Copying
    /// leaves those two as they are, adds neither a second value nor any of the
    /// caller's hop-by-hop headers, and still carries the other headers.
    #[test]
    fn websocket_upgrade_headers_survive_copying_the_callers_headers() {
        let req = Request::builder()
            .header(http::header::CONNECTION, "keep-alive, Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header(http::header::TE, "trailers")
            .header("Keep-Alive", "timeout=5")
            .header(http::header::PROXY_AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .header("X-Kept", "1")
            .finish();
        let builder = http::request::Builder::new()
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket");
        let copied = copy_server_request(&req, builder).unwrap();
        let headers = copied.headers_ref().unwrap();
        let values = |name: &str| {
            headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(values("connection"), ["Upgrade"]);
        assert_eq!(values("upgrade"), ["websocket"]);
        assert_eq!(values("te"), Vec::<String>::new());
        assert_eq!(values("keep-alive"), Vec::<String>::new());
        assert_eq!(values("proxy-authorization"), Vec::<String>::new());
        assert_eq!(values("x-kept"), ["1"]);
    }

    /// Names in a `Connection` header are matched without regard to case, and
    /// across a comma-separated list and several `Connection` header lines;
    /// tokens that are not header names are ignored.
    #[test]
    fn connection_listed_headers_are_not_forwarded_to_the_upstream() {
        let raw: &[(&str, &[u8])] = &[
            ("Connection", b"close,  X-HOP-One ,, x-hop-two"),
            ("connection", b"X-Hop-Three"),
            ("X-Hop-One", b"1"),
            ("X-Hop-Two", b"2"),
            ("X-Hop-Three", b"3"),
            ("X-Hop-Four", b"4"),
        ];
        for name in ["x-hop-one", "x-hop-two", "x-hop-three"] {
            let name = http::header::HeaderName::from_static(name);
            for (path, values) in upstream_values(&name, raw) {
                assert_eq!(values, Vec::<String>::new(), "{path} path, {name}");
            }
        }
        let unlisted = http::header::HeaderName::from_static("x-hop-four");
        for (path, values) in upstream_values(&unlisted, raw) {
            assert_eq!(values, ["4"], "{path} path");
        }
    }

    /// The same list applies to a response going back to the client: hop-by-hop
    /// headers and the headers the response's `Connection` header lists are
    /// dropped, the status and the other headers are kept.
    #[test]
    fn hop_by_hop_headers_are_not_copied_to_the_client_response() {
        let upstream = http::Response::builder()
            .status(StatusCode::CREATED)
            .header("Connection", "Close, X-HOP-One")
            .header("connection", "x-hop-two")
            .header("X-Hop-One", "1")
            .header("X-Hop-Two", "2")
            .header("Keep-Alive", "timeout=5")
            .header("Transfer-Encoding", "chunked")
            .header("Trailer", "Expires")
            .header("Proxy-Authorization", "Basic dXNlcjpwYXNz")
            .header("X-Kept", "3")
            .body(())
            .unwrap();
        let mut response: Response = "".into();
        copy_client_response(&upstream, &mut response);
        for name in [
            "connection",
            "x-hop-one",
            "x-hop-two",
            "keep-alive",
            "transfer-encoding",
            "trailer",
            "proxy-authorization",
        ] {
            assert!(!response.headers().contains_key(name), "{name} was copied");
        }
        assert_eq!(response.headers().get("x-kept").unwrap(), "3");
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    fn copied_response(upstream: http::response::Builder) -> Response {
        let mut response: Response = "".into();
        copy_client_response(&upstream.body(()).unwrap(), &mut response);
        response
    }

    fn header_values(response: &Response, name: &str) -> Vec<String> {
        response
            .headers()
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn upstream_clear_site_data_is_not_copied_to_the_client() {
        let response = copied_response(
            http::Response::builder()
                .header("Clear-Site-Data", "\"cookies\", \"storage\"")
                .header("clear-site-data", "\"*\"")
                .header("X-Kept", "1"),
        );
        assert!(!response.headers().contains_key("clear-site-data"));
        assert_eq!(response.headers().get("x-kept").unwrap(), "1");
    }

    #[test]
    fn proxied_response_gets_frame_protection_without_upstream_headers() {
        let response = copied_response(http::Response::builder());
        assert_eq!(
            header_values(&response, "content-security-policy"),
            ["frame-ancestors 'self'"]
        );
        assert_eq!(header_values(&response, "x-frame-options"), ["SAMEORIGIN"]);
    }

    #[test]
    fn frame_ancestors_csp_is_appended_beside_the_upstream_csp() {
        let response = copied_response(
            http::Response::builder()
                .header(
                    "Content-Security-Policy",
                    "default-src 'self'; frame-ancestors *",
                )
                .header("Content-Security-Policy", "img-src https:"),
        );
        assert_eq!(
            header_values(&response, "content-security-policy"),
            [
                "default-src 'self'; frame-ancestors *",
                "img-src https:",
                "frame-ancestors 'self'"
            ]
        );
    }

    #[test]
    fn x_frame_options_is_sameorigin_unless_upstream_denies() {
        for (upstream, expected) in [
            (vec!["DENY"], "DENY"),
            (vec![" deny "], "DENY"),
            (vec!["SAMEORIGIN"], "SAMEORIGIN"),
            (vec!["ALLOW-FROM https://evil.example"], "SAMEORIGIN"),
            (vec!["ALLOWALL"], "SAMEORIGIN"),
            (vec!["ALLOWALL", "DENY"], "DENY"),
            (vec!["DENY, SAMEORIGIN"], "DENY"),
            (vec!["sameorigin,deny"], "DENY"),
        ] {
            let mut builder = http::Response::builder();
            for value in &upstream {
                builder = builder.header("X-Frame-Options", *value);
            }
            let response = copied_response(builder);
            assert_eq!(
                header_values(&response, "x-frame-options"),
                [expected],
                "{upstream:?}"
            );
        }
    }

    /// A CSP `frame-ancestors` overrides `X-Frame-Options` in browsers, so an
    /// upstream DENY must get `'none'`, never `'self'`, or it becomes
    /// same-origin frameable.
    #[test]
    fn upstream_deny_gets_frame_ancestors_none() {
        for upstream in [
            vec!["DENY"],
            vec![" deny "],
            vec!["DENY, SAMEORIGIN"],
            vec!["SameOrigin,Deny"],
            vec!["SAMEORIGIN", "deny"],
        ] {
            let mut builder = http::Response::builder();
            for value in &upstream {
                builder = builder.header("X-Frame-Options", *value);
            }
            let response = copied_response(builder);
            assert_eq!(
                header_values(&response, "content-security-policy"),
                ["frame-ancestors 'none'"],
                "{upstream:?}"
            );
            assert_eq!(
                header_values(&response, "x-frame-options"),
                ["DENY"],
                "{upstream:?}"
            );
        }
    }

    /// The frame headers are added after `extend`, which would otherwise
    /// replace them with the upstream's same-name headers; a websocket
    /// response (built before the copy) gets them too.
    #[test]
    fn frame_protection_survives_a_prefilled_response() {
        let mut response: Response = Response::builder()
            .header("Content-Security-Policy", "frame-ancestors 'self'")
            .finish();
        let upstream = http::Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("Content-Security-Policy", "script-src 'none'")
            .body(())
            .unwrap();
        copy_client_response(&upstream, &mut response);
        assert_eq!(
            header_values(&response, "content-security-policy"),
            ["script-src 'none'", "frame-ancestors 'self'"]
        );
        assert_eq!(header_values(&response, "x-frame-options"), ["SAMEORIGIN"]);
    }

    fn forwarded_cookie_header(values: &[&str]) -> Option<String> {
        let mut request = Request::builder();
        for value in values {
            request = request.header(http::header::COOKIE, *value);
        }
        cookie_header_for_target(&request.finish())
    }

    #[test]
    fn accept_encoding_passes_through_except_for_pages() {
        let req = |accept: &str| {
            Request::builder()
                .header(http::header::ACCEPT, accept)
                .header(http::header::ACCEPT_ENCODING, "br, gzip")
                .finish()
        };
        assert_eq!(target_accept_encoding(&req("*/*")), "br, gzip");
        assert_eq!(
            target_accept_encoding(&req("text/html,application/xhtml+xml,*/*;q=0.8")),
            "identity"
        );
        assert_eq!(
            target_accept_encoding(&Request::builder().finish()),
            "identity"
        );
    }

    #[test]
    fn client_forwarding_headers_are_not_copied() {
        let req = Request::builder()
            .header(&X_FORWARDED_FOR, "203.0.113.10")
            .header(&X_FORWARDED_HOST, "evil.example")
            .header(&X_FORWARDED_PROTO, "https")
            .header(http::header::FORWARDED, "for=203.0.113.10")
            .header("x-real-ip", "203.0.113.10")
            .header("x-custom", "kept")
            .finish();
        let copied = copy_server_request(&req, http::Request::builder())
            .unwrap()
            .body(())
            .unwrap();
        let names: Vec<_> = copied.headers().keys().map(HeaderName::as_str).collect();
        assert_eq!(names, ["x-custom"]);
    }

    #[test]
    fn warpgate_ticket_is_not_copied_to_the_target() {
        let copied_authorization = |values: &[&str]| {
            let mut req = Request::builder().header(&X_WARPGATE_TICKET, "secret");
            for value in values {
                req = req.header(http::header::AUTHORIZATION, *value);
            }
            let copied = copy_server_request(&req.finish(), http::Request::builder())
                .unwrap()
                .body(())
                .unwrap();
            assert!(!copied.headers().contains_key(&X_WARPGATE_TICKET));
            copied
                .headers()
                .get(http::header::AUTHORIZATION)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        assert_eq!(copied_authorization(&["Warpgate secret"]), None);
        assert_eq!(copied_authorization(&["warpgate secret"]), None);
        assert_eq!(
            copied_authorization(&["Warpgate secret", "Basic dXNlcjpwYXNz"]),
            Some("Basic dXNlcjpwYXNz".to_owned())
        );
        assert_eq!(
            copied_authorization(&["Bearer target-token"]),
            Some("Bearer target-token".to_owned())
        );
    }

    #[test]
    fn request_cookie_header_omits_only_warpgate_cookies() {
        assert_eq!(
            forwarded_cookie_header(&[
                "target-session=one; warpgate-http-session=secret",
                "warpgate-http-session-extra=two; Warpgate-Http-Session=three",
                "__Host-warpgate-http-session=four; __Host-warpgate-handoff=five; handoff=six",
            ]),
            Some("target-session=one; warpgate-http-session-extra=two; handoff=six".to_string())
        );
    }

    #[test]
    fn request_cookie_header_omits_session_cookies_by_decoded_name() {
        assert_eq!(
            forwarded_cookie_header(&[
                "warpgate%2Dhttp%2Dsession=a; app=1",
                "\twarpgate-http-session\t=d; %77arpgate-http-session=e",
                "warpgate-http-session%20=f; Warpgate%2DHttp%2DSession=g; kept=h",
                "%5F%5FHost-warpgate-http-session=i; %5f%5fhost-warpgate-handoff=j",
            ]),
            Some("app=1; kept=h".to_string())
        );
    }

    #[test]
    fn request_cookie_header_is_reserialized() {
        assert_eq!(
            forwarded_cookie_header(&[
                " first = value ; warpgate-http-session=secret; token=abc== "
            ]),
            Some("first=value; token=abc==".to_string())
        );
    }

    /// A cookie with a UTF-8 value (one planted for a parent domain, say)
    /// neither hides the session sent beside it nor stops the page being
    /// served: the session is read and the cookie is forwarded to the target
    /// as the browser sent it.
    #[tokio::test]
    async fn a_non_ascii_cookie_beside_the_session_still_reaches_the_target() {
        use poem::middleware::CookieJarManager;
        use poem::test::TestClient;
        use poem::web::cookie::CookieJar;
        use poem::{EndpointExt, handler};
        use warpgate_common_http::auth::UnauthenticatedRequestContext;

        use crate::common::storage_session_id;
        use crate::middleware::CookieGateMiddleware;
        use crate::test_db::{memory_db, services};

        #[handler]
        fn to_target(req: &Request, jar: &CookieJar) -> Vec<u8> {
            assert_eq!(storage_session_id(jar).as_deref(), Some("S"));
            copy_server_request(req, http::Request::builder())
                .unwrap()
                .headers_ref()
                .and_then(|headers| headers.get(http::header::COOKIE))
                .map(|value| value.as_bytes().to_vec())
                .unwrap_or_default()
        }

        let ctx = UnauthenticatedRequestContext::new(services(memory_db().await).await).await;
        let app = to_target
            .with(CookieJarManager::new())
            .with(CookieGateMiddleware::new(false, None))
            .data(ctx);
        let sent = "__Host-warpgate-http-session=S; pref=caf\u{e9}; b=2";
        let resp = TestClient::new(app)
            .get("/")
            .header("host", "localhost")
            .header(
                http::header::COOKIE,
                HeaderValue::from_bytes(sent.as_bytes()).unwrap(),
            )
            .send()
            .await;
        resp.assert_status_is_ok();
        resp.assert_bytes("pref=caf\u{e9}; b=2".as_bytes()).await;
    }

    /// A header that is not UTF-8, or a part that is not a cookie, is left
    /// out; the rest of the cookies still go.
    #[test]
    fn request_cookie_header_skips_what_is_not_text_or_a_cookie() {
        let mut request = Request::builder();
        for value in [
            &b"a=1; pref=caf\xe9"[..],
            "pref=caf\u{e9}; b=2".as_bytes(),
            b"nameless; c=3",
        ] {
            request = request.header(
                http::header::COOKIE,
                HeaderValue::from_bytes(value).unwrap(),
            );
        }
        assert_eq!(
            cookie_header_for_target(&request.finish()),
            Some("pref=caf\u{e9}; b=2; c=3".to_string())
        );
    }

    #[test]
    fn request_cookie_header_is_omitted_without_target_cookies() {
        assert_eq!(
            forwarded_cookie_header(&["warpgate-http-session=secret"]),
            None
        );
    }

    #[tokio::test]
    async fn page_over_the_embed_limit_passes_through_unmodified() {
        let mut page = b"<html><head></head><body>".to_vec();
        page.resize(MAX_EMBED_PAGE_BYTES + 1, b'x');
        let chunks: Vec<_> = page
            .chunks(64 * 1024)
            .map(|chunk| Ok::<_, std::io::Error>(chunk.to_vec()))
            .collect();
        let upstream: reqwest::Response = http::Response::builder()
            .header(http::header::CONTENT_TYPE, "text/html")
            .body(reqwest::Body::wrap_stream(futures::stream::iter(chunks)))
            .unwrap()
            .into();

        let mut response: Response = "".into();
        copy_client_response(&upstream, &mut response);
        let (_close_tx, close_rx) = broadcast::channel(1);
        copy_client_body(upstream, &mut response, true, close_rx, None)
            .await
            .unwrap();

        assert_eq!(response.content_type(), Some("text/html"));
        assert_eq!(response.into_body().into_bytes().await.unwrap(), page);
    }

    fn make_options(url: &str) -> TargetHTTPOptions {
        TargetHTTPOptions {
            url: url.to_string(),
            tls: Default::default(),
            headers: Default::default(),
            external_host: None,
            single_websocket: false,
            path_allowlist: None,
            websocket_paths: None,
            signed_statement: false,
            sign_out_return: None,
            public: false,
            unix_socket: None,
        }
    }

    #[test]
    fn host_is_within_matches_whole_labels() {
        let base = "warpgate.example";
        for host in [
            "warpgate.example",
            "a.warpgate.example",
            "a.b.c.warpgate.example",
            "A.WarpGate.Example",
            "a.warpgate.example.",
            "warpgate.example:8443",
            "a.warpgate.example:443",
            "WARPGATE.EXAMPLE.:80",
        ] {
            assert!(host_is_within(host, base), "{host}");
        }
        for host in [
            "evilwarpgate.example",
            "warpgate.example.evil.test",
            "example",
            "other.example",
            "xwarpgate.example:8443",
            "",
            ".",
            ":8443",
        ] {
            assert!(!host_is_within(host, base), "{host}");
        }
        assert!(host_is_within("warpgate.example", "WARPGATE.example."));
        assert!(host_is_within(
            "a.warpgate.example",
            "warpgate.example:8888"
        ));
        for empty in ["", ".", ":80"] {
            assert!(!host_is_within("warpgate.example", empty), "{empty}");
            assert!(!host_is_within("", empty));
        }
    }

    /// The embedded UI goes into the pages of a target served on the main
    /// host, and never into those of a target bound to its own host.
    #[test]
    fn session_ui_is_not_embedded_on_a_bound_host() {
        let mut options = make_options("http://backend.internal");
        assert!(embeds_session_ui(&options));
        options.external_host = Some(String::new());
        assert!(embeds_session_ui(&options));
        options.external_host = Some("vm.example.test:8443".into());
        assert!(!embeds_session_ui(&options));
    }

    /// A page from a target bound to its own host reaches the browser as the
    /// target sent it, with nothing of Warpgate's added to it, and with the
    /// frame headers every proxied response gets. The same page from a
    /// target served on the main host is one the embedded UI goes into.
    #[tokio::test]
    async fn a_page_on_a_bound_host_is_passed_on_as_the_target_sent_it() {
        const PAGE: &str = "<html><head><title>t</title></head><body>page</body></html>";
        let upstream = || {
            reqwest::Response::from(
                http::Response::builder()
                    .header("Content-Type", "text/html; charset=utf-8")
                    .header("Content-Security-Policy", "frame-ancestors *")
                    .header("X-Frame-Options", "ALLOWALL")
                    .body(PAGE)
                    .unwrap(),
            )
        };

        let mut bound = make_options("http://backend.internal");
        bound.external_host = Some("vm.example.test:8443".into());
        let client_response = upstream();
        let mut response: Response = "".into();
        copy_client_response(&client_response, &mut response);
        let embed_ui = page_takes_session_ui(&bound, &response);
        assert!(!embed_ui);
        let (_close_tx, close_rx) = broadcast::channel(1);
        copy_client_body(client_response, &mut response, embed_ui, close_rx, None)
            .await
            .unwrap();
        assert_eq!(
            header_values(&response, "content-security-policy"),
            ["frame-ancestors *", "frame-ancestors 'self'"]
        );
        assert_eq!(header_values(&response, "x-frame-options"), ["SAMEORIGIN"]);
        let body = response.into_body().into_string().await.unwrap();
        assert_eq!(body, PAGE);
        assert!(!body.contains("warpgate"));

        let unbound = make_options("http://backend.internal");
        let mut response: Response = "".into();
        copy_client_response(&upstream(), &mut response);
        assert!(page_takes_session_ui(&unbound, &response));
    }

    #[test]
    fn rewrite_request_replaces_websocket_host() {
        let mut options = make_options("http://ingress.internal");
        options.headers = std::collections::HashMap::from([(
            "Host".to_string(),
            "backend.example.com".to_string(),
        )]);

        let request = rewrite_request(
            http::Request::builder().header(http::header::HOST, "ingress.internal"),
            &options,
        )
        .unwrap()
        .body(())
        .unwrap();

        let hosts = request
            .headers()
            .get_all(http::header::HOST)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(hosts, ["backend.example.com"]);
    }

    #[test]
    fn rewrite_response_strips_cookie_domain() {
        let mut resp = poem::Response::builder()
            .header(
                http::header::SET_COOKIE,
                "lsws_uid=abc; HttpOnly; Secure; Path=/; Domain=100.0.0.1",
            )
            .body(());

        let source_uri = Uri::try_from("https://100.0.0.1:7080/login.php").unwrap();

        rewrite_response(&mut resp, &source_uri).unwrap();

        let cookie_headers: Vec<_> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();

        assert_eq!(cookie_headers.len(), 1);
        let cookie = Cookie::parse(cookie_headers[0].as_str()).unwrap();
        assert_eq!(cookie.name(), "lsws_uid");
        assert_eq!(cookie.value(), "abc");
        assert_eq!(cookie.domain(), None);
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.secure(), Some(true));
    }

    #[test]
    fn rewrite_response_preserves_redirect_fragment() {
        // A hash-routed login redirect (`/@warpgate#/login?next=<page>`) must
        // keep its fragment through the authority rewrite; otherwise `next` is
        // lost and post-login lands on the bare gateway menu.
        let mut resp = poem::Response::builder()
            .status(http::StatusCode::FOUND)
            .header(http::header::LOCATION, "/@warpgate#/login?next=%2Fvms")
            .body(());

        let source_uri = Uri::try_from("http://100.0.0.1:8080/vms").unwrap();

        rewrite_response(&mut resp, &source_uri).unwrap();

        let location = resp
            .headers()
            .get(http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(location, "/@warpgate#/login?next=%2Fvms");
    }

    /// The `Location` the browser gets for one the target at `source` sent.
    fn rewritten_location(source: &str, location: &str) -> String {
        let mut resp = poem::Response::builder()
            .status(StatusCode::FOUND)
            .header(http::header::LOCATION, location)
            .body(());
        rewrite_response(&mut resp, &source.parse().unwrap()).unwrap();
        resp.header(http::header::LOCATION).unwrap().to_owned()
    }

    #[test]
    fn a_rewritten_redirect_stays_on_the_browsers_host() {
        const SOURCE: &str = "http://app:8080/a/b";
        for (sent, expected) in [
            ("http://app:8080//other.example/x", "/other.example/x"),
            ("http://app:8080///other.example/x", "/other.example/x"),
            ("http://app:8080/\\other.example/x", "/other.example/x"),
            ("/.//other.example/x", "/other.example/x"),
            ("/./\\other.example/x", "/other.example/x"),
            ("/%2e//other.example/x", "/other.example/x"),
            ("/.\t//other.example/x", "/other.example/x"),
            ("http://app:8080//", "/"),
            // An encoded slash, and any later one, does not start a host.
            ("/%2Fother.example/x", "/%2Fother.example/x"),
            ("/%5Cother.example/x", "/%5Cother.example/x"),
            ("/x//y?next=//z#//f", "/x//y?next=//z#//f"),
        ] {
            let location = rewritten_location(SOURCE, sent);
            assert_eq!(location, expected, "{sent:?}");
            let opened = Url::parse("https://warp.example.com/a/b")
                .unwrap()
                .join(&location)
                .unwrap();
            assert_eq!(opened.host_str(), Some("warp.example.com"), "{sent:?}");
        }
    }

    #[test]
    fn a_redirect_to_the_target_is_rewritten_whichever_way_its_port_is_given() {
        for (source, sent, expected) in [
            ("http://app/a", "http://app:80/x", "/x"),
            ("http://app:80/a", "http://app/x", "/x"),
            ("http://app:80/a", "/x", "/x"),
            ("https://app/a", "https://app:443/x", "/x"),
            ("http://app/a", "https://app:443/x", "/x"),
            ("ws://app:80/a", "http://app/x", "/x"),
            // Another port, or another host, is another address.
            ("http://app/a", "http://app:443/x", "http://app:443/x"),
            ("http://app:8080/a", "https://app/x", "https://app/x"),
            ("http://app/a", "http://other/x", "http://other/x"),
        ] {
            assert_eq!(
                rewritten_location(source, sent),
                expected,
                "{source} {sent}"
            );
        }
    }

    #[test]
    fn only_a_redirect_that_repeats_the_request_over_https_is_refused() {
        let refused = |method: Method, status: StatusCode, uri: &str, location: &str| {
            let response = Response::builder()
                .status(status)
                .header(http::header::LOCATION, location)
                .finish();
            only_redirects_to_https(&method, &uri.parse().unwrap(), &response)
        };
        let found = StatusCode::FOUND;
        assert!(refused(
            Method::GET,
            found,
            "http://app/x?a=1",
            "https://app/x?a=1"
        ));
        assert!(refused(
            Method::GET,
            found,
            "http://app:80/x",
            "https://app:443/x"
        ));
        assert!(refused(
            Method::HEAD,
            found,
            "http://app:8080/x",
            "https://app:8080/x"
        ));
        assert!(refused(
            Method::POST,
            StatusCode::PERMANENT_REDIRECT,
            "http://app/x",
            "https://app/x"
        ));

        assert!(!refused(
            Method::GET,
            found,
            "http://app/x",
            "https://app/y"
        ));
        assert!(!refused(
            Method::GET,
            found,
            "http://app/x?a=1",
            "https://app/x"
        ));
        assert!(!refused(Method::GET, found, "http://app/x", "/x"));
        assert!(!refused(
            Method::GET,
            found,
            "http://app/x",
            "https://other/x"
        ));
        assert!(!refused(
            Method::GET,
            found,
            "http://app:8080/x",
            "https://app/x"
        ));
        assert!(!refused(
            Method::GET,
            found,
            "https://app/x",
            "https://app/x"
        ));
        assert!(!refused(
            Method::GET,
            StatusCode::OK,
            "http://app/x",
            "https://app/x"
        ));
        // The browser asks for the address with a GET after this one.
        assert!(!refused(
            Method::POST,
            StatusCode::SEE_OTHER,
            "http://app/x",
            "https://app/x"
        ));
    }

    fn rewrite_cookie(set_cookie: &str) -> Cookie<'static> {
        let mut resp = poem::Response::builder()
            .header(http::header::SET_COOKIE, set_cookie)
            .body(());
        let source_uri = Uri::try_from("https://100.0.0.1:7080/index.php").unwrap();
        rewrite_response(&mut resp, &source_uri).unwrap();
        let cookie_headers: Vec<_> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(cookie_headers.len(), 1);
        Cookie::parse(cookie_headers[0].clone()).unwrap()
    }

    #[test]
    fn rewrite_response_drops_an_unparseable_set_cookie() {
        let mut resp = poem::Response::builder()
            .header(
                http::header::SET_COOKIE,
                HeaderValue::from_bytes(b"sid=caf\xe9; Path=/; Domain=example.com").unwrap(),
            )
            .header(http::header::SET_COOKIE, "ok=1; Domain=100.0.0.1")
            .body(());
        let source_uri = Uri::try_from("https://100.0.0.1:7080/index.php").unwrap();
        rewrite_response(&mut resp, &source_uri).unwrap();
        let forwarded: Vec<_> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(forwarded, ["ok=1"]);
    }

    #[test]
    fn unparseable_cookie_log_name_holds_no_value() {
        let value = HeaderValue::from_bytes(b"sid=caf\xe9secret; Domain=example.com").unwrap();
        assert_eq!(set_cookie_name_for_log(&value).as_deref(), Some("sid"));
        // Nothing identifying when no plain name can be had.
        let value = HeaderValue::from_bytes(b"caf\xe9=secret").unwrap();
        assert_eq!(set_cookie_name_for_log(&value), None);
        let value = HeaderValue::from_static("secretvalue-without-equals");
        assert_eq!(set_cookie_name_for_log(&value), None);
    }

    #[test]
    fn a_long_cookie_name_is_logged_cut_to_64_bytes_and_an_ellipsis() {
        let header = |name: &str| HeaderValue::from_str(&format!("{name}=v")).unwrap();
        let long = "n".repeat(100);
        assert_eq!(
            set_cookie_name_for_log(&header(&long)),
            Some(format!("{}…", "n".repeat(64)))
        );
        // Exactly 64 bytes is logged whole.
        let exact = "e".repeat(64);
        assert_eq!(set_cookie_name_for_log(&header(&exact)), Some(exact));
        // The cut backs up to a char boundary.
        let multi_byte = format!("{}{}", "a".repeat(63), "\u{e9}".repeat(10));
        assert!(!multi_byte.is_char_boundary(64));
        assert_eq!(
            truncated_cookie_name(&multi_byte),
            format!("{}…", "a".repeat(63))
        );
    }

    #[test]
    fn rewrite_response_drops_warpgate_session_cookies() {
        let mut resp = poem::Response::builder()
            .header(http::header::SET_COOKIE, "app=1; Path=/")
            .header(http::header::SET_COOKIE, "warpgate-http-session=x; Path=/")
            .header(
                http::header::SET_COOKIE,
                "warpgate%2Dhttp%2Dsession=x; Path=/",
            )
            .header(http::header::SET_COOKIE, " warpgate-http-session =x")
            .header(http::header::SET_COOKIE, "no-equals-sign")
            .header(http::header::SET_COOKIE, "other=2; Path=/")
            .body(());
        let source_uri = Uri::try_from("https://100.0.0.1:7080/index.php").unwrap();

        rewrite_response(&mut resp, &source_uri).unwrap();

        let names: Vec<String> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| {
                Cookie::parse(v.to_str().unwrap().to_owned())
                    .unwrap()
                    .name()
                    .to_owned()
            })
            .collect();
        assert_eq!(names, ["app", "other"]);
    }

    /// The key of a handoff never reaches a target, whatever its name is
    /// spelled like and on whatever path it was sent.
    #[test]
    fn a_handoffs_key_is_not_forwarded() {
        assert_eq!(
            forwarded_cookie_header(&[
                "app=1; __Secure-warpgate-handoff-key-0a1b=secret",
                "__secure-Warpgate-handoff-key-=secret; %5F%5FSecure-warpgate-handoff-key-x=secret; b=2",
            ]),
            Some("app=1; b=2".to_string())
        );
        assert_eq!(
            forwarded_cookie_header(&["__Secure-warpgate-handoff-key-0a1b=secret"]),
            None
        );
    }

    #[test]
    fn target_set_cookie_check_drops_warpgate_names_and_look_alikes() {
        let is_dropped =
            |value: &str| target_set_cookie_is_dropped(&HeaderValue::from_str(value).unwrap());

        for value in [
            "warpgate-http-session=x",
            "warpgate%2Dhttp%2Dsession=x",
            "%77arpgate-http-session=x",
            " warpgate-http-session =x",
            "\twarpgate-http-session\t=x; HttpOnly",
            "  warpgate%2Dhttp%2Dsession  =x",
            "=warpgate-http-session=x",
            " =warpgate%2Dhttp%2Dsession=x",
            "warpgate-http-session",
            "warpgate-http-session; Path=/",
            "",
            "Warpgate-Http-Session=x",
            "warpgate-http-session%20=x",
            "warpgate-loopback-session=x; Path=/",
            "warpgate%2dloopback%2dsession=x",
            "WARPGATE-LOOPBACK-SESSION=x",
            "__Host-warpgate-http-session=x; Path=/; Secure",
            "__host-WARPGATE-http-session=x",
            "%5F%5FHost-warpgate-http-session=x; Domain=example.com",
            "__Host-warpgate-handoff=x",
            "__HOST-Warpgate-Handoff=x",
            "__Secure-warpgate-handoff-key-0a1b=x; Path=/@warpgate/handoff",
            "%5F%5FSecure-Warpgate-Handoff-Key-0a1b=x; Domain=example.com",
        ] {
            assert!(is_dropped(value), "{value:?} must be dropped");
        }
        for value in [
            "app=1",
            "warpgate-http-session-extra=x",
            "warpgate-http-session%21=x",
            "__Secure-warpgate-http-session=x",
            "warpgate-handoff=x",
            "app=warpgate-http-session=x",
        ] {
            assert!(!is_dropped(value), "{value:?} must be kept");
        }
    }

    #[test]
    fn rewrite_response_keeps_past_expiration() {
        // A past-dated deletion cookie would otherwise drop the live session
        // cookie and cause a login loop. https://github.com/warp-tech/warpgate/issues/2112
        let cookie =
            rewrite_cookie("lsws_uid=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(cookie.value(), "deleted");
        assert!(matches!(
            cookie.expires(),
            Some(cookie::Expiration::DateTime(_))
        ));
    }

    #[test]
    fn rewrite_response_removes_future_expiration() {
        // A future expiry is dropped, so the cookie only lives for the browser session.
        let cookie = rewrite_cookie("lsws_uid=abc; Path=/; Expires=Tue, 01 Jan 2999 00:00:00 GMT");
        assert_eq!(cookie.expires(), None);
    }

    fn strip(pq: &str) -> String {
        strip_warpgate_internal_query_params(&PathAndQuery::from_str(pq).unwrap())
            .unwrap()
            .to_string()
    }

    #[test]
    fn strip_reserved_query_params() {
        assert_eq!(strip("/"), "/");
        assert_eq!(strip("/?a=1&b=2"), "/?a=1&b=2");
        assert_eq!(strip("/?warpgate-target=es"), "/");
        assert_eq!(strip("/search?warpgate-target=es&q=x"), "/search?q=x");
        assert_eq!(strip("/?q=x&warpgate-ticket=abc"), "/?q=x");
        assert_eq!(strip("/?warpgate-target=a&warpgate-ticket=b"), "/");
        assert_eq!(strip("/?warpgate%2Dtarget=a&q=x"), "/?q=x");
    }

    #[test]
    fn strip_keeps_other_query_bytes() {
        assert_eq!(strip("/?eyJhIjoxfQ=="), "/?eyJhIjoxfQ==");
        assert_eq!(strip("/c?eyJ+/w==&warpgate-ticket=t"), "/c?eyJ+/w==");
        assert_eq!(strip("/?a=%20b&c=d+e"), "/?a=%20b&c=d+e");
        assert_eq!(strip("/?flag&x=1"), "/?flag&x=1");
        assert_eq!(strip("/?a=1&&b=2"), "/?a=1&&b=2");
    }
}

/// The session lifetime cuts a WebSocket proxied to an HTTP target that is
/// still busy when the browser session ends.
#[cfg(test)]
mod session_lifetime_tests {
    use std::time::{Duration, Instant, SystemTime};

    use futures::SinkExt;
    use poem::web::Data;
    use poem::{EndpointExt, handler};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;
    use warpgate_common_http::SessionKeepalive;
    use warpgate_common_http::test_log::capture;
    use warpgate_core::recordings::test_support::log_events;

    use super::redirect_tests::{client, proxied_on_session, signed_in_context};
    use super::*;

    const LIFETIME: Duration = Duration::from_secs(2);

    #[derive(Clone)]
    pub(super) struct Upstream {
        pub(super) url: String,
        pub(super) ends_at: SystemTime,
        /// Held so the pump's revocation channel stays open.
        pub(super) close_tx: broadcast::Sender<()>,
    }

    #[handler]
    async fn proxied(
        req: &Request,
        ws: WebSocket,
        ctx: Data<&AuthenticatedRequestContext>,
        upstream: Data<&Upstream>,
    ) -> poem::Result<Response> {
        let keepalive = SessionKeepalive::new(Arc::new(()))
            .ending_at(Some(upstream.ends_at))
            .guard();
        proxy_ws(
            req,
            ws,
            &ctx,
            TargetId(uuid::Uuid::from_u128(1)),
            make_options(&upstream.url.replace("ws://", "http://")),
            upstream.close_tx.subscribe(),
            keepalive,
            None,
        )
        .await
        .map(IntoResponse::into_response)
    }

    fn make_options(url: &str) -> TargetHTTPOptions {
        TargetHTTPOptions {
            url: url.to_string(),
            tls: warpgate_common::Tls::default(),
            headers: std::collections::HashMap::default(),
            external_host: None,
            public: false,
            unix_socket: None,
            signed_statement: false,
            sign_out_return: None,
            single_websocket: false,
            path_allowlist: None,
            websocket_paths: None,
        }
    }

    /// An echoing WebSocket target; `closed` resolves once the proxied
    /// connection to it has ended.
    async fn echo_target() -> (String, tokio::sync::oneshot::Receiver<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/", listener.local_addr().unwrap());
        let (closed_tx, closed) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = ws.next().await {
                if message.is_text() && ws.send(message).await.is_err() {
                    break;
                }
            }
            let _ = closed_tx.send(());
        });
        (url, closed)
    }

    /// Serves [`proxied`] to `upstream` and returns its address.
    pub(super) async fn gateway(
        ctx: AuthenticatedRequestContext,
        upstream: Upstream,
    ) -> std::net::SocketAddr {
        let app = proxied
            .before(|mut req: Request| async move {
                req.extensions_mut().insert(Session::default());
                Ok(req)
            })
            .data(ctx)
            .data(upstream);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(
            poem::Server::new_with_acceptor(
                poem::listener::TcpAcceptor::from_tokio(listener).unwrap(),
            )
            .run(app),
        );
        addr
    }

    /// With a browser sending a message every 50 ms and the target echoing
    /// each, the proxied WebSocket stays open until the browser session's
    /// end, then closes on both sides: the browser's socket and the
    /// connection to the target.
    #[tokio::test]
    async fn a_busy_proxied_websocket_closes_when_the_session_ends() {
        let (target_url, target_closed) = echo_target().await;
        let ctx = signed_in_context().await;
        let (close_tx, _) = broadcast::channel(1);
        let opened = Instant::now();
        let upstream = Upstream {
            url: target_url,
            ends_at: SystemTime::now() + LIFETIME,
            close_tx,
        };
        let addr = gateway(ctx, upstream).await;

        let (mut browser, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
            .await
            .unwrap();
        let mut echoed = 0;
        let closed_after = loop {
            assert!(
                opened.elapsed() < LIFETIME + Duration::from_secs(3),
                "the socket outlived the session"
            );
            if browser.send(Message::text("tick")).await.is_err() {
                break opened.elapsed();
            }
            match tokio::time::timeout(Duration::from_millis(50), browser.next()).await {
                Ok(Some(Ok(Message::Text(_)))) => echoed += 1,
                Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => break opened.elapsed(),
                Ok(Some(Ok(_))) | Err(_) => {}
            }
        };
        assert!(
            closed_after >= LIFETIME.saturating_sub(Duration::from_millis(300)),
            "closed after {closed_after:?}, before the session ended"
        );
        assert!(echoed >= 10, "only {echoed} messages went through");
        assert!(
            matches!(
                tokio::time::timeout(Duration::from_secs(3), target_closed).await,
                Ok(Ok(()))
            ),
            "the connection to the target stayed open"
        );
    }

    /// How the session of a request that is waiting for the target ends.
    #[derive(Clone, Copy, Debug)]
    enum Ending {
        Time,
        Revoke,
    }

    const ENDS_AFTER: Duration = Duration::from_millis(800);

    /// A session that ends as `ending` says, [`ENDS_AFTER`] from now.
    fn ending_session(ending: Ending) -> (broadcast::Sender<()>, SystemTime) {
        let (close_tx, _) = broadcast::channel(1);
        match ending {
            Ending::Time => (close_tx, SystemTime::now() + ENDS_AFTER),
            Ending::Revoke => {
                let revoke = close_tx.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(ENDS_AFTER).await;
                    let _ = revoke.send(());
                });
                (close_tx, SystemTime::now() + Duration::from_secs(3600))
            }
        }
    }

    /// A target that takes one request, sends `start` and then nothing more.
    /// `closed` resolves once the connection to it has ended.
    async fn stalling_target(start: &'static str) -> (String, tokio::sync::oneshot::Receiver<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (closed_tx, closed) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 4096];
            assert!(stream.read(&mut buffer).await.unwrap() > 0);
            stream.write_all(start.as_bytes()).await.unwrap();
            while matches!(stream.read(&mut buffer).await, Ok(read) if read > 0) {}
            let _ = closed_tx.send(());
        });
        (addr, closed)
    }

    /// The request to a target that stalls after `start` gets a 410 when the
    /// session ends, not before, and the connection to the target is closed.
    async fn a_stalled_request_ends(start: &'static str, ending: Ending) {
        let (addr, target_closed) = stalling_target(start).await;
        let options = make_options(&format!("http://{addr}"));
        let ctx = signed_in_context().await;
        let client = client(&options);
        // The session starts only now: what is above can take a while.
        let opened = Instant::now();
        let (close_tx, ends_at) = ending_session(ending);
        // `capture` needs a global subscriber that wants every event.
        log_events();
        let logs = capture();
        let keepalive = SessionKeepalive::new(Arc::new(()))
            .ending_at(Some(ends_at))
            .guard();
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            proxied_on_session(
                &ctx,
                &client,
                "/",
                &options,
                close_tx.subscribe(),
                Some(keepalive),
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("{ending:?}: the request outlived the session"));

        let answer = answer.unwrap_err().into_response();
        assert_eq!(answer.status(), StatusCode::GONE, "{ending:?}");
        assert_eq!(
            answer.header(http::header::CACHE_CONTROL),
            Some("no-store"),
            "{ending:?}"
        );
        assert_eq!(answer.into_body().into_string().await.unwrap(), "");
        let logs = logs.text();
        assert_eq!(logs.matches("410 Gone").count(), 1, "{ending:?}: {logs}");
        assert!(
            opened.elapsed() >= ENDS_AFTER.saturating_sub(Duration::from_millis(50)),
            "{ending:?}: answered before the session ended"
        );
        assert!(
            matches!(
                tokio::time::timeout(Duration::from_secs(3), target_closed).await,
                Ok(Ok(()))
            ),
            "{ending:?}: the connection to the target stayed open"
        );
    }

    #[tokio::test]
    async fn a_request_the_target_never_answers_ends_with_the_session() {
        a_stalled_request_ends("", Ending::Time).await;
        a_stalled_request_ends("", Ending::Revoke).await;
    }

    /// Opens a WebSocket through the gateway to a target that answers its
    /// upgrade with `answer`, or never. Returns the status the browser gets and
    /// what is logged.
    async fn unopened_websocket(answer: &'static str) -> (u16, String) {
        let (addr, target_closed) = stalling_target(answer).await;
        let ctx = signed_in_context().await;
        let (close_tx, ends_at) = ending_session(Ending::Revoke);
        log_events();
        let logs = capture();
        let upstream = Upstream {
            url: format!("ws://{addr}/"),
            ends_at,
            close_tx,
        };
        let gateway = gateway(ctx, upstream).await;
        let opened = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(format!("ws://{gateway}/ws")),
        )
        .await
        .expect("the request outlived its session");
        let Err(tungstenite::Error::Http(response)) = opened else {
            panic!("not refused: {opened:?}");
        };
        tokio::time::timeout(Duration::from_secs(3), target_closed)
            .await
            .expect("the connection to the target stayed open")
            .unwrap();
        (response.status().as_u16(), logs.text())
    }

    /// A WebSocket whose session ended before the target accepted it is a
    /// request with a 410 in the log; any other failure stays an error.
    #[tokio::test]
    async fn a_websocket_that_ends_with_its_session_is_not_logged_as_an_error() {
        const REFUSED: &str = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        for (answer, expected, line, other) in [
            ("", 410, "410 Gone", "WebSocket proxy failed"),
            (REFUSED, 502, "WebSocket proxy failed", "410 Gone"),
        ] {
            let (status, logs) = unopened_websocket(answer).await;
            assert_eq!(status, expected, "{logs}");
            assert_eq!(logs.matches(line).count(), 1, "{logs}");
            assert!(!logs.contains(other), "{logs}");
        }
    }

    /// The page is one that gets the session menu, so it is read whole before
    /// the browser gets any of it.
    const HALF_A_PAGE: &str =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1000\r\n\r\n<html><head>";

    #[tokio::test]
    async fn a_page_that_stalls_half_way_ends_at_the_sessions_end() {
        a_stalled_request_ends(HALF_A_PAGE, Ending::Time).await;
    }

    #[tokio::test]
    async fn a_page_that_stalls_half_way_ends_at_a_revoke() {
        a_stalled_request_ends(HALF_A_PAGE, Ending::Revoke).await;
    }

    #[tokio::test]
    async fn a_websocket_upgrade_the_target_never_answers_ends_with_the_session() {
        for ending in [Ending::Time, Ending::Revoke] {
            let (target, target_closed) = stalling_target("").await;
            let ctx = signed_in_context().await;
            let opened = Instant::now();
            let (close_tx, ends_at) = ending_session(ending);
            let addr = gateway(
                ctx,
                Upstream {
                    url: format!("ws://{target}/"),
                    ends_at,
                    close_tx,
                },
            )
            .await;
            let answer = tokio::time::timeout(
                Duration::from_secs(5),
                tokio_tungstenite::connect_async(format!("ws://{addr}/")),
            )
            .await
            .unwrap_or_else(|_| panic!("{ending:?}: the upgrade outlived the session"));

            let Err(tungstenite::Error::Http(answer)) = answer else {
                panic!("{ending:?}: not refused: {answer:?}");
            };
            assert_eq!(answer.status(), StatusCode::GONE, "{ending:?}");
            assert_eq!(
                answer.headers().get(http::header::CACHE_CONTROL).unwrap(),
                "no-store",
                "{ending:?}"
            );
            assert!(
                opened.elapsed() >= ENDS_AFTER.saturating_sub(Duration::from_millis(50)),
                "{ending:?}: answered before the session ended"
            );
            assert!(
                matches!(
                    tokio::time::timeout(Duration::from_secs(3), target_closed).await,
                    Ok(Ok(()))
                ),
                "{ending:?}: the connection to the target stayed open"
            );
        }
    }
}

/// How large a message through a proxied WebSocket may be.
#[cfg(test)]
mod websocket_limit_tests {
    use std::time::{Duration, SystemTime};

    use futures::{SinkExt, Stream};
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::net::TcpListener;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{CloseCode, Data, OpCode};
    use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
    use tokio_tungstenite::tungstenite::{Error, Message};
    use warpgate_common::UserId;

    use super::redirect_tests::context_as;
    use super::session_lifetime_tests::{Upstream, gateway};
    use super::*;
    use crate::public_target::public_session_authorization;
    use crate::websocket_limit::ANONYMOUS_WEBSOCKET_LIMIT as LIMIT;

    #[derive(Clone, Copy, Debug)]
    enum Sender {
        Browser,
        Target,
    }

    /// What one side of the WebSocket got: the sizes of the messages, and the
    /// code of the close frame.
    #[derive(Debug, PartialEq, Eq)]
    struct Got {
        messages: Vec<usize>,
        closed: Option<u16>,
    }

    fn got(messages: &[usize], closed: CloseCode) -> Got {
        Got {
            messages: messages.to_vec(),
            closed: Some(closed.into()),
        }
    }

    fn anonymous() -> SessionAuthorization {
        public_session_authorization(TargetId(uuid::Uuid::from_u128(1)))
    }

    /// A message of `len` bytes in frames of at most `frame` bytes, and a close
    /// frame.
    fn in_frames(len: usize, frame: usize) -> Vec<Message> {
        let mut left = len;
        let mut frames = Vec::new();
        while left > 0 {
            let part = left.min(frame);
            left -= part;
            let kind = if frames.is_empty() {
                Data::Binary
            } else {
                Data::Continue
            };
            let frame = Frame::message(vec![0u8; part], OpCode::Data(kind), left == 0);
            frames.push(Message::Frame(frame));
        }
        frames.push(Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        })));
        frames
    }

    async fn read_to_end(mut source: impl Stream<Item = Result<Message, Error>> + Unpin) -> Got {
        let mut got = Got {
            messages: vec![],
            closed: None,
        };
        while let Some(Ok(message)) = source.next().await {
            match message {
                Message::Close(frame) => got.closed = frame.map(|frame| frame.code.into()),
                message => got.messages.push(message.len()),
            }
        }
        got
    }

    /// Sends `messages` to `sender` while both sides are read, as browsers do.
    /// Returns what the sender and the receiver got.
    async fn send<A, B>(
        sender: WebSocketStream<A>,
        receiver: WebSocketStream<B>,
        messages: Vec<Message>,
    ) -> (Got, Got)
    where
        A: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut sink, source) = sender.split();
        let sending = async {
            for message in messages {
                // Fails once the gateway has closed the connection.
                if sink.send(message).await.is_err() {
                    break;
                }
            }
        };
        let ((), sender, receiver) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(sending, read_to_end(source), read_to_end(receiver))
        })
        .await
        .expect("the WebSocket stayed open");
        (sender, receiver)
    }

    /// Sends a message of `len` bytes in frames of `frame` bytes through a
    /// gateway that serves `auth`. Returns what the sender and the receiver got.
    async fn pass(
        auth: SessionAuthorization,
        from: Sender,
        len: usize,
        frame: usize,
    ) -> (Got, Got) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (close_tx, _) = broadcast::channel(1);
        let upstream = Upstream {
            url: format!("ws://{}/", listener.local_addr().unwrap()),
            ends_at: SystemTime::now() + Duration::from_secs(3600),
            close_tx,
        };
        let addr = gateway(context_as(auth).await, upstream).await;
        // A message arrives in one frame, however it was sent, so a receiver
        // with the library's limit on frames would refuse the largest ones.
        let no_limits = Some(
            WebSocketConfig::default()
                .max_message_size(None)
                .max_frame_size(None),
        );
        let url = format!("ws://{addr}/");
        let (browser, target) = tokio::join!(
            tokio_tungstenite::connect_async_with_config(url, no_limits, false),
            async {
                let (stream, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_async_with_config(stream, no_limits)
                    .await
                    .unwrap()
            }
        );
        let (browser, _) = browser.unwrap();
        let messages = in_frames(len, frame);
        match from {
            Sender::Browser => send(browser, target, messages).await,
            Sender::Target => send(target, browser, messages).await,
        }
    }

    /// A message above the limit, in one frame or in several that are each
    /// below it: both sides get a close frame with code 1009, and the receiver
    /// nothing of the message.
    async fn assert_too_large(from: Sender) {
        for frame in [LIMIT + 1, LIMIT / 2] {
            assert_eq!(
                pass(anonymous(), from, LIMIT + 1, frame).await,
                (got(&[], CloseCode::Size), got(&[], CloseCode::Size)),
                "in frames of {frame} bytes"
            );
        }
    }

    #[tokio::test]
    async fn an_anonymous_visitor_cannot_send_a_message_above_the_limit() {
        assert_too_large(Sender::Browser).await;
    }

    #[tokio::test]
    async fn an_anonymous_visitor_does_not_get_a_message_above_the_limit() {
        assert_too_large(Sender::Target).await;
    }

    #[tokio::test]
    async fn an_anonymous_visitors_messages_pass_up_to_the_limit() {
        for from in [Sender::Browser, Sender::Target] {
            for frame in [LIMIT, LIMIT / 2] {
                let (_, receiver) = pass(anonymous(), from, LIMIT, frame).await;
                assert_eq!(
                    receiver,
                    got(&[LIMIT], CloseCode::Normal),
                    "{from:?}, in frames of {frame} bytes"
                );
            }
        }
    }

    /// The library's defaults: 64 MiB for a message, 16 MiB for a frame.
    #[tokio::test]
    async fn a_named_users_messages_keep_the_librarys_limits() {
        const MESSAGE: usize = 64 << 20;
        let user_id = UserId(uuid::Uuid::from_u128(7));
        let user = SessionAuthorization::User {
            user_id,
            username: "alice".into(),
        };
        let ticket = SessionAuthorization::Ticket {
            user_id,
            username: "alice".into(),
            target_id: TargetId(uuid::Uuid::from_u128(1)),
            ticket_id: None,
        };
        for auth in [user, ticket] {
            for from in [Sender::Browser, Sender::Target] {
                let (_, receiver) = pass(auth.clone(), from, MESSAGE, 16 << 20).await;
                assert_eq!(
                    receiver,
                    got(&[MESSAGE], CloseCode::Normal),
                    "{from:?}, {auth:?}"
                );
            }
        }
    }
}

/// What a slow side of a proxied WebSocket gets once the other has closed.
#[cfg(test)]
mod slow_receiver_tests {
    use std::time::{Duration, SystemTime};

    use futures::SinkExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

    use super::redirect_tests::signed_in_context;
    use super::session_lifetime_tests::{Upstream, gateway};
    use super::*;

    const MESSAGE_BYTES: usize = 1 << 20;
    /// More than the connections hold, so the queue is in use, and less than
    /// both hold.
    const FITS: u8 = 24;
    /// More than the queue and the connections hold together.
    const FILLS: u8 = 60;

    type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

    fn close() -> Message {
        Message::Close(Some(CloseFrame {
            code: 4001.into(),
            reason: "done".into(),
        }))
    }

    /// A browser and a target, connected through the gateway in a session that
    /// ends after `lasts`.
    async fn connected(lasts: Duration, close_tx: broadcast::Sender<()>) -> (Socket, Socket) {
        let ctx = signed_in_context().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Upstream {
            url: format!("ws://{}/", listener.local_addr().unwrap()),
            ends_at: SystemTime::now() + lasts,
            close_tx,
        };
        let addr = gateway(ctx, upstream).await;
        let (browser, target) = tokio::join!(
            tokio_tungstenite::connect_async(format!("ws://{addr}/")),
            async {
                let (stream, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_async(MaybeTlsStream::Plain(stream))
                    .await
                    .unwrap()
            }
        );
        (browser.unwrap().0, target)
    }

    /// Sends `count` messages and a close frame, then reads until the end.
    async fn send_and_close(mut source: Socket, count: u8) {
        for i in 0..count {
            let message = Message::Binary(vec![i; MESSAGE_BYTES].into());
            if source.send(message).await.is_err() {
                return;
            }
        }
        let _ = source.send(close()).await;
        while let Some(Ok(_)) = source.next().await {}
    }

    /// The slow side starts to read late, and sends a ping and a message then
    /// and before every message it reads. It gets everything all the same.
    async fn a_slow_side_that_sends_gets_everything(from_target: bool) {
        for count in [FITS, FILLS] {
            let (close_tx, _) = broadcast::channel(1);
            let (browser, target) = connected(Duration::from_secs(3600), close_tx).await;
            let (source, mut slow) = if from_target {
                (target, browser)
            } else {
                (browser, target)
            };
            let source = tokio::spawn(send_and_close(source, count));
            tokio::time::sleep(Duration::from_millis(500)).await;

            let mut next = 0;
            loop {
                slow.send(Message::Ping(vec![1].into())).await.unwrap();
                slow.send(Message::text("still here")).await.unwrap();
                let message = loop {
                    match tokio::time::timeout(Duration::from_secs(20), slow.next())
                        .await
                        .expect("nothing more arrives")
                    {
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(message)) => break message,
                        end => panic!("{end:?} after {next} of {count} messages"),
                    }
                };
                if message.is_close() {
                    assert_eq!(message, close());
                    break;
                }
                assert!(
                    message == Message::Binary(vec![next; MESSAGE_BYTES].into()),
                    "message {next} is not the one sent"
                );
                next += 1;
            }
            assert_eq!(next, count);
            while let Some(Ok(_)) = slow.next().await {}
            tokio::time::timeout(Duration::from_secs(5), source)
                .await
                .expect("the connection of the side that closed stayed open")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn a_slow_browser_that_sends_gets_everything_and_the_close_frame() {
        with_time_limit(a_slow_side_that_sends_gets_everything(true)).await;
    }

    #[tokio::test]
    async fn a_slow_target_that_sends_gets_everything_and_the_close_frame() {
        with_time_limit(a_slow_side_that_sends_gets_everything(false)).await;
    }

    async fn with_time_limit(test: impl Future<Output = ()>) {
        tokio::time::timeout(Duration::from_secs(50), test)
            .await
            .expect("still running");
    }

    /// What waits for a slow browser is dropped at the session's end and at a
    /// revoke, whether the target has closed or its messages still wait too.
    #[tokio::test]
    async fn the_sessions_end_drops_what_waits_for_a_slow_browser() {
        /// Long enough to connect and to fill the queue on a busy machine.
        const ENDS_AFTER: Duration = Duration::from_secs(4);
        let case = async |revoke, count| {
            let (close_tx, _) = broadcast::channel(1);
            let lasts = if revoke {
                Duration::from_secs(3600)
            } else {
                ENDS_AFTER
            };
            let (mut browser, target) = connected(lasts, close_tx.clone()).await;
            let source = tokio::spawn(send_and_close(target, count));
            if revoke {
                tokio::time::sleep(Duration::from_millis(500)).await;
                close_tx.send(()).unwrap();
            } else {
                tokio::time::sleep(ENDS_AFTER).await;
            }
            // Generous: without the end, much would still wait after it.
            tokio::time::timeout(Duration::from_secs(20), source)
                .await
                .expect("the connection to the target outlived the session")
                .unwrap();

            // What the connection itself held.
            let mut got = 0;
            while let Some(Ok(message)) = browser.next().await {
                assert!(!message.is_close(), "the close frame came through");
                got += 1;
            }
            assert!(got < count, "all {count} messages came through");
        };
        with_time_limit(async {
            tokio::join!(
                case(true, FITS),
                case(true, FILLS),
                case(false, FITS),
                case(false, FILLS),
            );
        })
        .await;
    }
}

#[cfg(test)]
mod redirect_tests {
    use std::sync::Mutex;

    use poem::web::Data;
    use poem::{EndpointExt, handler};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_common_http::auth::UnauthenticatedRequestContext;
    use warpgate_common_http::test_log::capture;
    use warpgate_core::recordings::test_support::log_events;

    use super::*;
    use crate::test_db::{memory_db, services};

    /// A target that redirects every request to `location`, in which `{addr}`
    /// is its own address. Counts the connections made to it.
    async fn redirecting_target(location: &str) -> (String, Arc<Mutex<usize>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let answer = format!(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            location.replace("{addr}", &addr)
        );
        let connections = Arc::new(Mutex::new(0));
        let counted = connections.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                *counted.lock().unwrap() += 1;
                let _ = stream.read(&mut [0; 4096]).await;
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        (addr, connections)
    }

    async fn proxied(path: &'static str, options: &TargetHTTPOptions) -> poem::Result<Response> {
        let (_close_tx, close_rx) = broadcast::channel(1);
        let ctx = signed_in_context().await;
        proxied_on_session(&ctx, &client(options), path, options, close_rx, None).await
    }

    /// A request of a signed-in user for `path`, on a session that `close_rx`
    /// revokes and that ends with `keepalive_guard`.
    pub(super) async fn proxied_on_session(
        ctx: &AuthenticatedRequestContext,
        client: &reqwest::Client,
        path: &'static str,
        options: &TargetHTTPOptions,
        close_rx: broadcast::Receiver<()>,
        keepalive_guard: Option<SessionKeepaliveGuard>,
    ) -> poem::Result<Response> {
        let req = Request::builder()
            .uri(Uri::from_static(path))
            .extension(Session::default())
            .finish();
        proxied_request(&req, ctx, client, options, close_rx, keepalive_guard).await
    }

    async fn proxied_request(
        req: &Request,
        ctx: &AuthenticatedRequestContext,
        client: &reqwest::Client,
        options: &TargetHTTPOptions,
        close_rx: broadcast::Receiver<()>,
        keepalive_guard: Option<SessionKeepaliveGuard>,
    ) -> poem::Result<Response> {
        proxy_normal_inner(
            req,
            ctx,
            Body::empty(),
            client,
            TargetId(uuid::Uuid::from_u128(1)),
            "wiki",
            options,
            close_rx,
            keepalive_guard,
        )
        .await
    }

    pub(super) fn client(options: &TargetHTTPOptions) -> reqwest::Client {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        build_client(options).unwrap()
    }

    pub(super) async fn signed_in_context() -> AuthenticatedRequestContext {
        context_as(SessionAuthorization::User {
            user_id: warpgate_common::UserId(uuid::Uuid::new_v4()),
            username: "alice".into(),
        })
        .await
    }

    pub(super) async fn context_as(auth: SessionAuthorization) -> AuthenticatedRequestContext {
        UnauthenticatedRequestContext::new(services(memory_db().await).await)
            .await
            .to_authenticated(RequestAuthorization::Session(auth))
    }

    fn options(url: String) -> TargetHTTPOptions {
        serde_json::from_value(serde_json::json!({ "url": url })).unwrap()
    }

    fn with_allowlist(url: String) -> TargetHTTPOptions {
        TargetHTTPOptions {
            path_allowlist: Some(vec!["/x".into()]),
            ..options(url)
        }
    }

    fn with_statement(url: String) -> TargetHTTPOptions {
        TargetHTTPOptions {
            signed_statement: true,
            ..options(url)
        }
    }

    /// With either option the target is asked once, and the redirect that
    /// would go round is a 502 whose log line names the target.
    #[tokio::test]
    async fn a_redirect_to_https_is_not_followed_where_an_option_forbids_it() {
        for with_option in [with_allowlist, with_statement] {
            let (addr, connections) = redirecting_target("https://{addr}/x").await;
            // `capture` needs a global subscriber that wants every event.
            log_events();
            let logs = capture();
            let response = proxied("/x", &with_option(format!("http://{addr}")))
                .await
                .unwrap();

            assert_eq!(*connections.lock().unwrap(), 1);
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(response.header(http::header::LOCATION), None);
            let line = logs.text();
            assert_eq!(line.matches("https URL").count(), 1, "{line}");
            assert!(line.contains("wiki"), "{line}");
        }
    }

    /// A target that sets a cookie with a redirect to the same address over
    /// https, and serves the page once the cookie comes back: the browser gets
    /// both, and its second request gets the page. The browser may not store
    /// the redirect, or it would not ask again.
    #[tokio::test]
    async fn a_redirect_to_https_that_sets_a_cookie_reaches_the_browser() {
        #[handler]
        fn app(req: &Request, status: Data<&StatusCode>) -> Response {
            if req.header(http::header::COOKIE) == Some("seen=1") {
                return "the page".into_response();
            }
            let host = req.header(http::header::HOST).unwrap();
            Response::builder()
                .status(**status)
                .header(http::header::LOCATION, format!("https://{host}/x"))
                .header(http::header::SET_COOKIE, "seen=1; Path=/")
                .header(http::header::CACHE_CONTROL, "max-age=3600")
                .finish()
        }
        for (with_option, status) in [
            (
                with_allowlist as fn(String) -> TargetHTTPOptions,
                StatusCode::MOVED_PERMANENTLY,
            ),
            (with_allowlist, StatusCode::FOUND),
            (with_allowlist, StatusCode::PERMANENT_REDIRECT),
            (with_statement, StatusCode::FOUND),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let acceptor = poem::listener::TcpAcceptor::from_tokio(listener).unwrap();
            tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app.data(status)));
            let options = with_option(url);
            let ctx = signed_in_context().await;
            let client = client(&options);
            // Open until the bodies are read: closing it is a revoke.
            let (close_tx, _) = broadcast::channel(1);
            let ask = async |cookie: Option<String>| {
                let mut req = Request::builder().uri(Uri::from_static("/x"));
                if let Some(cookie) = cookie {
                    req = req.header(http::header::COOKIE, cookie);
                }
                let req = req.extension(Session::default()).finish();
                proxied_request(&req, &ctx, &client, &options, close_tx.subscribe(), None)
                    .await
                    .unwrap()
            };

            let first = ask(None).await;
            assert_eq!(first.status(), status);
            assert_eq!(first.header(http::header::LOCATION), Some("/x"));
            let stored: Vec<_> = first
                .headers()
                .get_all(http::header::CACHE_CONTROL)
                .iter()
                .collect();
            assert_eq!(stored, ["no-store"], "{status}");
            let cookie = first.header(http::header::SET_COOKIE).unwrap();
            assert!(cookie.starts_with("seen=1"), "{cookie}");

            let cookie = cookie.split(';').next().unwrap().to_owned();
            let second = ask(Some(cookie)).await;
            assert_eq!(second.status(), StatusCode::OK);
            assert_eq!(second.header(http::header::CACHE_CONTROL), None, "{status}");
            assert_eq!(second.into_body().into_string().await.unwrap(), "the page");
        }
    }

    /// A redirect to another path reaches the browser, which asks for it, so
    /// that it passes the target's checks like any other request.
    #[tokio::test]
    async fn a_redirect_to_another_path_over_https_is_left_to_the_browser() {
        let (addr, connections) = redirecting_target("https://{addr}/login").await;
        let response = proxied("/x", &with_allowlist(format!("http://{addr}")))
            .await
            .unwrap();
        assert_eq!(*connections.lock().unwrap(), 1);
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(response.header(http::header::LOCATION), Some("/login"));
    }

    /// Without the options the client follows by itself, as before: the
    /// target is asked again, over TLS, which this one does not speak.
    #[tokio::test]
    async fn a_redirect_to_https_is_followed_without_the_options() {
        let (addr, connections) = redirecting_target("https://{addr}/x").await;
        let error = proxied("/x", &options(format!("http://{addr}")))
            .await
            .unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_GATEWAY);
        assert!(*connections.lock().unwrap() > 1);
    }

    #[tokio::test]
    async fn a_redirect_is_rewritten_when_the_targets_url_holds_credentials() {
        let (addr, _) = redirecting_target("http://{addr}/login?next=1").await;
        log_events();
        let logs = capture();
        let response = proxied("/x", &options(format!("http://name-c1:word-c2@{addr}")))
            .await
            .unwrap();
        assert_eq!(
            response.header(http::header::LOCATION),
            Some("/login?next=1")
        );
        let told = format!("{:?}{}", response.headers(), logs.text());
        assert!(told.contains("Rewrote a redirect"), "{told}");
        assert!(!told.contains("-c1") && !told.contains("-c2"), "{told}");
    }
}
