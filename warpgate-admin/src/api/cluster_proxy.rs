//! Cross-node proxy for node-owned resources.
//!
//! An in-progress recording's data, and a live session's handle, exist only on
//! the node that owns the connection. For these to be reachable from other
//! nodes, the requests are proxied between nodes.
//!
//! A URL handler on another node calls [`proxy_or_serve`] (or [`proxy_or_serve_websocket`])
//! after auth. If the resource is on another node, it forwards the request there,
//! otherwise it runs the local serve logic.
//!
//! Cross-node proxy requests are authenticated by the sending node's pinned TLS
//! client certificate (see `warpgate_common_http::cluster_tls`); the receiving
//! side then trusts the identity headers stamped here.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use futures::{Sink, Stream, StreamExt, TryStreamExt};
use poem::http::header::{CONNECTION, CONTENT_LENGTH, COOKIE, HOST, TRANSFER_ENCODING, UPGRADE};
use poem::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use poem::web::websocket::WebSocket;
use poem::{Body, IntoResponse, Request, Response};
use poem_openapi::types::ParseFromJSON;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config, tungstenite,
};
use warpgate_ca::CLUSTER_TLS_SNI_NAME;
use warpgate_common::helpers::websocket::{
    TungsteniteCompatibleWebsocketMessage, connected_websocket_config, pump_websockets,
    served_websocket_config, websocket_connect_failed,
};
use warpgate_common::http_headers::ForwardFilter;
use warpgate_common::{UserId, UserSessionId};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::errors::gone_error;
use warpgate_common_http::logging::get_client_ip;
use warpgate_common_http::{
    AuthenticatedRequestContext, LoginWatch, RequestAuthorization, X_WARPGATE_CLUSTER_CLIENT_HOST,
    X_WARPGATE_CLUSTER_CLIENT_IP, X_WARPGATE_CLUSTER_CLIENT_PROTO, X_WARPGATE_CLUSTER_IDENTITY,
    X_WARPGATE_CLUSTER_IDENTITY_TOKEN, X_WARPGATE_CLUSTER_NODE, browser_session_of,
    is_cluster_peer_request, trusted_host_header, trusted_proto,
};
use warpgate_core::Services;
use warpgate_core::cluster::{NOTIFICATION_TIMEOUT, PeerConnection};
pub use warpgate_core::cluster::{Owner, RemoteNode};

/// Who a forwarded request acts as on the peer.
enum ForwardIdentity<'a> {
    /// An authenticated request: the peer runs it as this user and re-checks
    /// ownership of whatever the path names. The browser session cookie is
    /// dropped — peer hops authenticate via the node's TLS identity, not the
    /// cookie.
    User(&'a RequestAuthorization),
    /// An in-progress, not-yet-authenticated login: there is no identity to
    /// stamp, and the session cookie is forwarded instead so the peer resolves
    /// the same session and reaches the auth state only it holds.
    PendingLogin,
}

impl ForwardIdentity<'_> {
    fn as_headers(&self) -> Vec<(HeaderName, String)> {
        match self {
            Self::User(auth) => request_authorization_as_forwarded_identity_headers(auth),
            Self::PendingLogin => vec![],
        }
    }

    const fn forwards_cookie(&self) -> bool {
        matches!(self, Self::PendingLogin)
    }
}

fn request_authorization_as_forwarded_identity_headers(
    auth: &RequestAuthorization,
) -> Vec<(HeaderName, String)> {
    let Some(user) = auth.as_full_user() else {
        return vec![];
    };
    let mut headers = vec![(
        X_WARPGATE_CLUSTER_IDENTITY.clone(),
        user.user_id().to_string(),
    )];
    if matches!(auth, RequestAuthorization::UserToken { .. }) {
        headers.push((X_WARPGATE_CLUSTER_IDENTITY_TOKEN.clone(), "1".into()));
    }
    headers
}

/// Serve a request with `serve_local`, or if the resource is owned by another
/// node, forward the request there instead.
pub async fn proxy_or_serve<F, Fut, B: Serialize, R: ReparseForwardedResponse>(
    ctx: &AuthenticatedRequestContext,
    req: &Request,
    owner: Owner,
    body: Option<&B>,
    serve_local: F,
) -> poem::Result<R>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    proxy_or_serve_as(
        ctx,
        ForwardIdentity::User(&ctx.auth),
        req,
        owner,
        body,
        serve_local,
    )
    .await
}

/// [`proxy_or_serve`] for a login step that has not authenticated yet: the peer
/// is reached as the browser session rather than as a user.
pub async fn proxy_or_serve_pending_login<F, Fut, B: Serialize, R: ReparseForwardedResponse>(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
    owner: Owner,
    body: Option<&B>,
    serve_local: F,
) -> poem::Result<R>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    proxy_or_serve_as(
        ctx,
        ForwardIdentity::PendingLogin,
        req,
        owner,
        body,
        serve_local,
    )
    .await
}

async fn proxy_or_serve_as<F, Fut, B: Serialize, R: ReparseForwardedResponse>(
    ctx: &UnauthenticatedRequestContext,
    identity: ForwardIdentity<'_>,
    req: &Request,
    owner: Owner,
    body: Option<&B>,
    serve_local: F,
) -> poem::Result<R>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    match owner {
        Owner::Remote(remote) => {
            let response = forward_http_inner(
                ctx.services(),
                req,
                &path_and_query(req),
                remote,
                identity,
                body.map(|b| serde_json::to_vec(&b))
                    .transpose()
                    .context("serializing body for forwarding")?,
            )
            .await?;

            Ok(R::reparse_forwarded_response(response).await?)
        }
        Owner::Local => serve_local().await,
    }
}

/// The same for a WebSocket with which a page shows something
/// ([`ForwardedWebSocket::View`]).
pub async fn proxy_or_serve_websocket<F, Fut>(
    ctx: &AuthenticatedRequestContext,
    req: &Request,
    ws: WebSocket,
    owner: Owner,
    serve_local: F,
) -> poem::Result<Response>
where
    F: FnOnce(WebSocket) -> Fut,
    Fut: Future<Output = poem::Result<Response>>,
{
    match owner {
        Owner::Remote(remote) => {
            forward_websocket(ctx, req, ws, remote, ForwardedWebSocket::View).await
        }
        Owner::Local => serve_local(ws).await,
    }
}

fn reject_second_hop(req: &Request) -> poem::Result<()> {
    if is_cluster_peer_request(req) {
        return Err(poem::Error::from_string(
            "Refusing to forward an already-forwarded cluster request",
            StatusCode::BAD_GATEWAY,
        ));
    }
    Ok(())
}

/// The sessions that something this node passes to another one belongs to. Keeps
/// the browser session in use until dropped, unless `login` is passive.
struct SessionWatch {
    login: LoginWatch,
    /// The session the peer runs, if it shows one.
    shown: Option<UserSessionId>,
}

impl SessionWatch {
    /// Watches the browser session `req` belongs to, the session `shown`, and
    /// the closes of all sessions of `user_id`, from now on: from before the
    /// peer is asked, which refuses a session closed earlier. A 410 if the
    /// browser session is closed already.
    async fn start(
        services: &Services,
        req: &Request,
        shown: Option<UserSessionId>,
        user_id: Option<UserId>,
    ) -> poem::Result<Self> {
        let login = LoginWatch::start_for(req, services, browser_session_of(req), user_id).await?;
        Ok(Self { login, shown })
    }

    /// Resolves when one of the sessions is closed ([`LoginWatch::closed`]). Once
    /// `peer_done` is set, the row of the session shown no longer counts: the
    /// peer ends it too when it is over by itself, and what it sent last is
    /// still delivered.
    async fn closed(&mut self, peer_done: &AtomicBool) {
        self.login.closed(self.shown, peer_done).await;
    }

    /// What `work` results in, or a 410 when one of the sessions is closed or
    /// the browser session ends before it is done. `work` is dropped then, and
    /// with it a connection it was opening.
    async fn unless_over<T>(&mut self, work: impl Future<Output = T>) -> poem::Result<T> {
        let ends_at = self.login.ends_at();
        let peer_done = AtomicBool::new(false);
        tokio::select! {
            biased;
            () = self.closed(&peer_done) => Err(gone_error()),
            () = warpgate_common_http::session_ended_at(ends_at) => Err(gone_error()),
            result = work => Ok(result),
        }
    }

    /// Whether what the peer has opened may go to the browser at all: not when
    /// one of the sessions has been closed meanwhile, or the browser session is
    /// at its end. A session shown that is over by itself may have something to
    /// say, so only the row of one that was closed counts.
    async fn is_open(&mut self) -> bool {
        let open = self.login.is_open_in_db(self.shown);
        self.unless_over(open).await.unwrap_or(false)
    }
}

/// Connect to the first reachable resolved address.
async fn connect_any(
    addrs: &[SocketAddr],
) -> Result<tokio::net::TcpStream, Option<std::io::Error>> {
    let mut last_error = None;
    for addr in addrs {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error)
}

/// Forwards `req` to `owner` as `identity`. When the browser session it belongs
/// to ends before the peer has answered, the answer is a 410 and the peer is no
/// longer waited for. Not so for a step of a login: it may end that session
/// itself, for a sign-in as another user, and then goes on, as it does on one
/// node.
async fn forward_http_inner(
    services: &Services,
    req: &Request,
    path: &str,
    owner: RemoteNode,
    identity: ForwardIdentity<'_>,
    body: Option<Vec<u8>>,
) -> poem::Result<Response> {
    reject_second_hop(req)?;

    let user_id = match &identity {
        ForwardIdentity::User(auth) => auth.as_full_user().map(|user| user.user_id()),
        ForwardIdentity::PendingLogin => None,
    };
    let mut watch = SessionWatch::start(services, req, None, user_id).await?;

    let headers = headers_for_peer(req.headers(), identity.forwards_cookie());

    let request = services
        .cluster
        .peer_request(&owner, req.method().clone(), path);
    let is_login_step = matches!(identity, ForwardIdentity::PendingLogin);
    let request = if is_login_step {
        request.await
    } else {
        watch.unless_over(request).await?
    };
    let mut request = request?.headers(headers);
    for (name, value) in identity.as_headers() {
        request = request.header(name, value);
    }
    // The peer's TCP peer is this node, so pass on who the client really is.
    if let Some(client_ip) = get_client_ip(req, services).await {
        request = request.header(X_WARPGATE_CLUSTER_CLIENT_IP.clone(), client_ip);
    }
    // Likewise the host and scheme the client used, resolved here with this
    // node's own trust settings; the client's raw forwarding headers stop here.
    let should_trust_x_forwarded = services
        .config
        .lock()
        .await
        .store
        .http
        .trust_x_forwarded_headers;
    if let Some(host) = trusted_host_header(should_trust_x_forwarded, req) {
        request = request.header(X_WARPGATE_CLUSTER_CLIENT_HOST.clone(), host);
    }
    request = request.header(
        X_WARPGATE_CLUSTER_CLIENT_PROTO.clone(),
        trusted_proto(should_trust_x_forwarded, req).as_str(),
    );
    if let Some(body) = body {
        request = request.body(body);
    }
    let response = if is_login_step {
        request.send().await
    } else {
        watch.unless_over(request.send()).await?
    }
    .map_err(|error| poem::error::BadGateway(error.without_url()))?;

    let mut builder = Response::builder().status(response.status());
    let filter = ForwardFilter::new(response.headers());
    for (name, value) in response.headers() {
        if should_forward(&filter, name) {
            builder = builder.header(name, value);
        }
    }
    Ok(builder.body(Body::from_bytes_stream(
        response
            .bytes_stream()
            .map_err(|error| std::io::Error::other(error.without_url())),
    )))
}

/// What a WebSocket that goes to another node is to the browser session it was
/// opened from.
#[derive(Clone, Copy)]
pub enum ForwardedWebSocket {
    /// Somebody's work in this session, a web terminal or desktop. It keeps the
    /// browser session in use.
    Client(UserSessionId),
    /// Something a page shows for as long as it is open, whether or not anyone
    /// looks. It keeps nothing in use.
    View,
}

/// Forwards a WebSocket to the node `owner`. It ends when the session it is a
/// client of is closed, the
/// browser session it was opened from, or all of the user's: see
/// [`relay_until_closed`]. When that happens before the peer is connected to,
/// or the browser session is closed already, the answer is a 410. When it
/// happens after that and before the relay starts, the browser gets nothing. The
/// peer has [`NOTIFICATION_TIMEOUT`] to open its side.
pub async fn forward_websocket(
    ctx: &AuthenticatedRequestContext,
    req: &Request,
    ws: WebSocket,
    owner: RemoteNode,
    kind: ForwardedWebSocket,
) -> poem::Result<Response> {
    reject_second_hop(req)?;
    let user_id = ctx.auth.as_full_user().map(|user| user.user_id());
    let shown = match kind {
        ForwardedWebSocket::Client(session_id) => Some(session_id),
        ForwardedWebSocket::View => None,
    };
    let mut watch = SessionWatch::start(ctx.services(), req, shown, user_id).await?;
    if shown.is_none() {
        watch.login = watch.login.passive();
    }
    let connecting = tokio::time::timeout(NOTIFICATION_TIMEOUT, connect_to_peer(ctx, req, &owner));
    // The peer serves the forwarded identity, not the browser session: the
    // socket is cut here when that session ends (a fixed time after its
    // sign-in).
    let peer = watch.unless_over(connecting).await?.map_err(|_| {
        poem::error::BadGateway(std::io::Error::from(std::io::ErrorKind::TimedOut))
    })??;

    Ok(ws
        .config(served_websocket_config(None))
        .on_upgrade(move |socket| async move {
            // The time a closed session leaves for the last messages is for a
            // WebSocket that was open before. This one is cut on both sides.
            if watch.is_open().await {
                relay_until_closed(socket, peer, watch).await;
            }
        })
        .into_response())
}

/// Opens the WebSocket `req` asks for to the peer `owner`.
async fn connect_to_peer(
    ctx: &AuthenticatedRequestContext,
    req: &Request,
    owner: &RemoteNode,
) -> poem::Result<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>> {
    let cluster = &ctx.services().cluster;
    let PeerConnection { tls, addrs, port } = cluster.peer_connection(owner).await?;
    let host = format!("{CLUSTER_TLS_SNI_NAME}:{port}");
    let url = format!("wss://{host}{}", path_and_query(req));

    let mut builder = poem::http::Request::builder()
        .uri(&url)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(poem::http::header::SEC_WEBSOCKET_VERSION, "13")
        .header(
            poem::http::header::SEC_WEBSOCKET_KEY,
            tungstenite::handshake::client::generate_key(),
        )
        .header(HOST, host)
        .header(X_WARPGATE_CLUSTER_NODE.clone(), cluster.node_id.to_string());
    for (name, value) in request_authorization_as_forwarded_identity_headers(&ctx.auth) {
        builder = builder.header(name, value);
    }
    let request = builder.body(()).map_err(poem::error::InternalServerError)?;

    let stream = connect_any(&addrs).await.map_err(|e| {
        poem::error::BadGateway(e.unwrap_or_else(|| std::io::Error::other("no peer address")))
    })?;

    upgrade_to_peer(request, stream, Connector::Rustls(Arc::new(tls))).await
}

/// How long the browser may still get messages once its session was closed. The
/// owner node ends the WebSocket at the same time, with a message and a close
/// frame that say why; a web terminal that misses them opens it again and again.
const CLOSED_SESSION_GRACE: Duration = Duration::from_secs(1);

/// Passes messages between the browser and the peer until one of them is done,
/// or one of the sessions in `watch` is closed or at its end. Then hangs up on
/// both. After a close nothing more goes to the peer, and for
/// [`CLOSED_SESSION_GRACE`] what it still sends goes to the browser.
async fn relay_until_closed<C, M, CE, P>(client: C, peer: P, mut watch: SessionWatch)
where
    C: Stream<Item = Result<M, CE>> + Sink<M>,
    M: TungsteniteCompatibleWebsocketMessage,
    P: Stream<Item = Result<tungstenite::Message, tungstenite::Error>>
        + Sink<tungstenite::Message, Error = tungstenite::Error>,
    anyhow::Error: From<CE> + From<<C as Sink<M>>::Error>,
{
    let identity = |msg| std::future::ready(anyhow::Ok(msg));
    // Set when the peer has sent its last message.
    let peer_done = AtomicBool::new(false);
    let (peer_sink, peer_source) = peer.split();
    let peer_source = peer_source.inspect(|message| {
        if message
            .as_ref()
            .map_or(true, tungstenite::Message::is_close)
        {
            peer_done.store(true, Ordering::SeqCst);
        }
    });
    let (to_peer, to_client) =
        pump_websockets(client.split(), (peer_sink, peer_source), identity, identity);
    let mut to_client = std::pin::pin!(to_client);
    let session_ends_at = watch.login.ends_at();
    tokio::select! {
        biased;
        () = watch.closed(&peer_done) => {
            // `to_peer` is dropped by now, with what waited in it.
            let _ = tokio::time::timeout(CLOSED_SESSION_GRACE, to_client).await;
        }
        () = warpgate_common_http::session_ended_at(session_ends_at) => {}
        _ = &mut to_client => {}
        _ = to_peer => {}
    }
}

/// Opens the WebSocket to the peer over `stream`. A refused upgrade is a 502
/// that keeps only the peer's status ([`websocket_connect_failed`]).
async fn upgrade_to_peer<S>(
    request: poem::http::Request<()>,
    stream: S,
    connector: Connector,
) -> poem::Result<WebSocketStream<MaybeTlsStream<S>>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let config = connected_websocket_config(None);
    let (peer, _) = client_async_tls_with_config(request, stream, Some(config), Some(connector))
        .await
        .map_err(websocket_connect_failed)?;
    Ok(peer)
}

fn path_and_query(req: &Request) -> String {
    req.original_uri()
        .path_and_query()
        .map_or_default(|p| p.as_str().to_string())
}

/// The session cookie's name inside a node, behind its cookie gate.
const INNER_SESSION_COOKIE_NAME: &[u8] = b"warpgate-http-session";
/// The session cookie's name in a browser on a TLS listener, the only name
/// a node's cookie gate accepts it under there.
const HOST_SESSION_COOKIE_NAME: &[u8] = b"__Host-warpgate-http-session";

/// The client's headers that go to the peer. Every line of a header is kept: a
/// browser may send its cookies in more than one, and the cookie gate splits
/// them over two. With `forward_cookie`, the session cookie goes under the
/// browser's name: the peer's gate reads the request as a browser's and drops
/// the inner name as the old domain-wide cookie.
fn headers_for_peer(client_headers: &HeaderMap, forward_cookie: bool) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let filter = ForwardFilter::new(client_headers);
    for (name, value) in client_headers {
        if forward_cookie && name == COOKIE {
            headers.append(COOKIE, browser_cookie_header(value));
        } else if should_forward(&filter, name) {
            headers.append(name.clone(), value.clone());
        }
    }
    headers
}

/// `value` with an exact inner session cookie pair renamed to the browser's
/// name; every other byte is kept as it is.
fn browser_cookie_header(value: &HeaderValue) -> HeaderValue {
    let mut renamed = false;
    let mut out = Vec::with_capacity(value.len() + 8);
    for (index, pair) in value.as_bytes().split(|byte| *byte == b';').enumerate() {
        if index > 0 {
            out.push(b';');
        }
        let rest = pair.trim_ascii_start();
        out.extend_from_slice(pair.get(..pair.len() - rest.len()).unwrap_or_default());
        match rest
            .strip_prefix(INNER_SESSION_COOKIE_NAME)
            .filter(|tail| tail.first() == Some(&b'='))
        {
            Some(tail) => {
                renamed = true;
                out.extend_from_slice(HOST_SESSION_COOKIE_NAME);
                out.extend_from_slice(tail);
            }
            None => out.extend_from_slice(rest),
        }
    }
    if !renamed {
        return value.clone();
    }
    HeaderValue::from_bytes(&out).unwrap_or_else(|_| value.clone())
}

/// Cluster-hop header filter: everything the shared forwarding rules block
/// (connection management plus any `x-warpgate-*` credential), plus message
/// framing — the body is re-streamed, so the original framing headers don't
/// apply — and the client's cookies: the peer hop is authorized by the node's
/// TLS identity alone. The client's own forwarding headers and any
/// `x-warpgate-cluster-*` header are dropped; the peer gets the host, scheme
/// and address this node resolved, in cluster-only headers.
fn should_forward(filter: &ForwardFilter, name: &HeaderName) -> bool {
    filter.allows(name) && name != CONTENT_LENGTH && name != TRANSFER_ENCODING && name != COOKIE
}

pub trait ReparseForwardedResponse: Sized {
    fn reparse_forwarded_response(
        response: Response,
    ) -> impl Future<Output = poem::Result<Self>> + Send;
}

/// Parses a forwarded response body as a poem-openapi object, which have no
/// serde impls of their own.
pub async fn parse_forwarded_body<T: ParseFromJSON>(response: Response) -> poem::Result<T> {
    let bytes = response
        .into_body()
        .into_bytes()
        .await
        .map_err(poem::error::InternalServerError)?;
    let value = serde_json::from_slice(&bytes).map_err(poem::error::InternalServerError)?;
    T::parse_from_json(Some(value))
        .map_err(|e| poem::Error::from_string(e.into_message(), StatusCode::INTERNAL_SERVER_ERROR))
}

/// A peer response outside the endpoint's own set of outcomes, surfaced with the
/// peer's status and body rather than parsed as one of them.
pub async fn forwarded_error(response: Response) -> poem::Error {
    let status = response.status();
    let body = response.into_body().into_string().await.unwrap_or_default();
    poem::Error::from_string(body, status)
}

impl ReparseForwardedResponse for Response {
    async fn reparse_forwarded_response(response: Response) -> poem::Result<Self> {
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use poem::http::{HeaderMap, HeaderName};
    use uuid::Uuid;
    use warpgate_common::http_headers::{
        X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO, X_REAL_IP,
    };
    use warpgate_common::{UserId, UserSessionId};
    use warpgate_common_http::auth::SessionAuthorization;
    use warpgate_common_http::{
        RequestAuthorization, X_WARPGATE_CLUSTER_CLIENT_HOST, X_WARPGATE_CLUSTER_CLIENT_IP,
        X_WARPGATE_CLUSTER_CLIENT_PROTO, X_WARPGATE_CLUSTER_IDENTITY,
        X_WARPGATE_CLUSTER_IDENTITY_TOKEN,
    };
    use warpgate_core::cluster::REAP_INTERVAL;

    use super::{
        ForwardFilter, headers_for_peer,
        request_authorization_as_forwarded_identity_headers as headers,
        should_forward as should_forward_with,
    };

    fn should_forward(name: &HeaderName) -> bool {
        should_forward_with(&ForwardFilter::new(&HeaderMap::new()), name)
    }

    #[test]
    fn forwarded_identity_keeps_the_token_marker() {
        let names = |auth| -> Vec<_> { headers(&auth).into_iter().map(|(name, _)| name).collect() };

        let session = RequestAuthorization::Session(SessionAuthorization::User {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
        });
        assert_eq!(names(session), [X_WARPGATE_CLUSTER_IDENTITY.clone()]);

        let token = RequestAuthorization::UserToken {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
        };
        assert_eq!(
            names(token),
            [
                X_WARPGATE_CLUSTER_IDENTITY.clone(),
                X_WARPGATE_CLUSTER_IDENTITY_TOKEN.clone()
            ]
        );

        assert!(names(RequestAuthorization::AdminToken).is_empty());
    }

    #[test]
    fn should_forward_drops_the_clients_forwarding_headers() {
        for name in [
            &X_FORWARDED_FOR,
            &X_FORWARDED_HOST,
            &X_FORWARDED_PROTO,
            &X_REAL_IP,
            &poem::http::header::FORWARDED,
        ] {
            assert!(!should_forward(name), "{name} was forwarded");
        }
    }

    #[test]
    fn should_forward_drops_client_sent_cluster_headers() {
        for name in [
            &X_WARPGATE_CLUSTER_CLIENT_HOST,
            &X_WARPGATE_CLUSTER_CLIENT_IP,
            &X_WARPGATE_CLUSTER_CLIENT_PROTO,
            &X_WARPGATE_CLUSTER_IDENTITY,
        ] {
            assert!(!should_forward(name), "{name} was forwarded");
        }
    }

    #[test]
    fn should_forward_keeps_ordinary_headers() {
        assert!(should_forward(&HeaderName::from_static("accept")));
    }

    #[test]
    fn every_cookie_line_reaches_the_peer_of_a_pending_login() {
        let mut client = HeaderMap::new();
        client.append("cookie", "warpgate-http-session=S".parse().unwrap());
        client.append("cookie", "a=1".parse().unwrap());
        client.append("accept", "*/*".parse().unwrap());
        let sent = headers_for_peer(&client, true);
        let cookies: Vec<_> = sent.get_all("cookie").iter().collect();
        assert_eq!(cookies, ["__Host-warpgate-http-session=S", "a=1"]);
        assert!(sent.contains_key("accept"));
        assert!(!headers_for_peer(&client, false).contains_key("cookie"));
    }

    /// A forwarded login step carries both of the cookie gate's `Cookie`
    /// headers, the session under the name the peer's gate accepts, and the
    /// other header's bytes (not ASCII here) unchanged.
    #[test]
    fn a_forwarded_login_step_keeps_every_cookie_header() {
        use poem::http::HeaderValue;
        use poem::http::header::COOKIE;
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            HeaderValue::from_static("warpgate-http-session=s3ss; x=1"),
        );
        let other = HeaderValue::from_bytes("planted=caf\u{e9}; y=2".as_bytes()).unwrap();
        headers.append(COOKIE, other.clone());
        headers.append("accept", HeaderValue::from_static("*/*"));

        let forwarded = headers_for_peer(&headers, true);
        let cookies: Vec<_> = forwarded.get_all(COOKIE).iter().cloned().collect();
        assert_eq!(
            cookies,
            vec![
                HeaderValue::from_static("__Host-warpgate-http-session=s3ss; x=1"),
                other,
            ]
        );
        assert!(forwarded.contains_key("accept"));

        // Without the browser's cookie, none is forwarded.
        assert!(!headers_for_peer(&headers, false).contains_key(COOKIE));
    }

    /// Only the exact session pair is renamed.
    #[test]
    fn only_the_exact_session_pair_is_renamed() {
        use poem::http::HeaderValue;
        use poem::http::header::COOKIE;
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            HeaderValue::from_static("warpgate-http-session-x=1;warpgate-http-session=2"),
        );
        let forwarded = headers_for_peer(&headers, true);
        assert_eq!(
            forwarded.get(COOKIE).unwrap(),
            "warpgate-http-session-x=1;__Host-warpgate-http-session=2"
        );
    }

    /// A peer that refuses the WebSocket upgrade is logged by its status
    /// alone: the headers and body of its answer are not.
    #[tokio::test]
    async fn a_refused_peer_upgrade_is_logged_by_its_status() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_tungstenite::Connector;
        use warpgate_common_http::logging::log_request_error;
        use warpgate_common_http::test_log::logged;

        const COOKIE: &str = "sid-sentinel-4d17";
        const LOCATION: &str = "loc-sentinel-a0c3";
        const BODY: &str = "body-sentinel-e62b";

        let (client, mut peer) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = peer.read(&mut buf).await.unwrap();
                assert!(n > 0, "the request ended early");
                request.extend_from_slice(buf.get(..n).unwrap());
            }
            let answer = format!(
                "HTTP/1.1 302 Found\r\nSet-Cookie: sid={COOKIE}\r\n\
                 Location: /login?next={LOCATION}\r\nContent-Length: {}\r\n\r\n{BODY}",
                BODY.len()
            );
            peer.write_all(answer.as_bytes()).await.unwrap();
            peer.flush().await.unwrap();
        });
        let request = poem::http::Request::builder()
            .uri("ws://peer.invalid/x")
            .header(poem::http::header::CONNECTION, "Upgrade")
            .header(poem::http::header::UPGRADE, "websocket")
            .header(poem::http::header::SEC_WEBSOCKET_VERSION, "13")
            .header(
                poem::http::header::SEC_WEBSOCKET_KEY,
                tokio_tungstenite::tungstenite::handshake::client::generate_key(),
            )
            .header(poem::http::header::HOST, "peer.invalid")
            .body(())
            .unwrap();
        // The refused upgrade is an error.
        let error = super::upgrade_to_peer(request, client, Connector::Plain)
            .await
            .err()
            .unwrap();
        assert_eq!(error.status(), poem::http::StatusCode::BAD_GATEWAY);

        let uri: poem::http::Uri = "/x".parse().unwrap();
        let line = logged(|| {
            log_request_error(&poem::http::Method::GET, &uri, None, &error);
        });
        assert!(line.contains("Request failed"), "{line}");
        assert!(line.contains("302"), "{line}");
        // A response's body is logged as its bytes, not as text.
        let body_bytes = format!("{:?}", BODY.as_bytes());
        let body_bytes = body_bytes.trim_matches(['[', ']']);
        for secret in [COOKIE, LOCATION, BODY, body_bytes] {
            assert!(!line.contains(secret), "{line}");
        }
    }

    /// The WebSocket to a peer holds a limited amount unsent.
    #[tokio::test]
    async fn the_websocket_to_a_peer_has_a_limit_on_what_waits_unsent() {
        use tokio_tungstenite::Connector;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (near, far) = tokio::io::duplex(4096);
        let request = "ws://peer.invalid/x".into_client_request().unwrap();
        let (peer, _far) = tokio::join!(
            super::upgrade_to_peer(request, near, Connector::Plain),
            tokio_tungstenite::accept_async(far),
        );
        assert_eq!(peer.unwrap().get_config().max_write_buffer_size, 65 << 20);
    }

    impl super::SessionWatch {
        fn new(
            closes: warpgate_core::SessionCloses,
            db: sea_orm::DatabaseConnection,
            shown: Option<UserSessionId>,
            browser_session: Option<UserSessionId>,
            user_id: Option<UserId>,
            ends_at: Option<std::time::SystemTime>,
        ) -> Self {
            let keepalive =
                warpgate_common_http::SessionKeepalive::new(Arc::new(())).ending_at(ends_at);
            let login = warpgate_common_http::LoginWatch::new(
                closes,
                db,
                browser_session,
                user_id,
                Some(&keepalive),
            );
            Self { login, shown }
        }
    }

    type FarEnd = tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>;

    /// A WebSocket forwarded between a browser and a peer, whose ends these are,
    /// through connections that hold 1024 bytes.
    async fn forwarded(
        services: &warpgate_core::Services,
        shown: UserSessionId,
        browser_session: Option<UserSessionId>,
        user_id: UserId,
    ) -> (FarEnd, FarEnd, tokio::task::JoinHandle<()>) {
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::protocol::Role;

        let (browser, browser_side) = tokio::io::duplex(1024);
        let (peer, peer_side) = tokio::io::duplex(1024);
        let browser_side = WebSocketStream::from_raw_socket(browser_side, Role::Server, None).await;
        let peer_side = WebSocketStream::from_raw_socket(peer_side, Role::Client, None).await;
        let closes = services.state.lock().await.watch_closes();
        (
            WebSocketStream::from_raw_socket(browser, Role::Client, None).await,
            WebSocketStream::from_raw_socket(peer, Role::Server, None).await,
            tokio::spawn(super::relay_until_closed(
                browser_side,
                peer_side,
                super::SessionWatch::new(
                    closes,
                    services.db.clone(),
                    Some(shown),
                    browser_session,
                    Some(user_id),
                    None,
                ),
            )),
        )
    }

    /// Where an [`echoing_peer`] says hello first.
    const GREETING_PATH: &str = "/greeting";

    /// Where a [`forwarding_node`] passes a request on as a step of a login.
    const LOGIN_PATH: &str = "/login";

    /// A peer node whose identity is `peer`, which echoes on every WebSocket and
    /// answers any other request with a 201. As soon as another node connects, before it has asked for anything, the
    /// sessions `scope` of `services` are closed. Its port, and a count of the
    /// connections.
    async fn echoing_peer(
        services: &warpgate_core::Services,
        peer: &warpgate_ca::ClusterTlsIdentity,
        scope: warpgate_core::SessionsFilter,
    ) -> (u16, Arc<AtomicUsize>) {
        use futures::{SinkExt, StreamExt};
        use poem::listener::{Listener, TcpListener};
        use poem::web::websocket::{Message as PoemMessage, WebSocket};
        use poem::{FromRequest, IntoResponse, Request, Server};
        use warpgate_common::NodeId;
        use warpgate_common_http::cluster_tls::{
            ClusterAwareTlsConfigs, PeerRegistry, cluster_aware_tls_acceptor,
        };
        use warpgate_core::{Services, SessionsFilter, State};
        use warpgate_tls::{TlsCertificateAndPrivateKey, TlsCertificateBundle, TlsPrivateKey};

        /// Asked who a node is while its TLS handshake runs.
        struct ClosingRegistry {
            services: Services,
            scope: SessionsFilter,
            asked: Arc<AtomicUsize>,
        }

        impl PeerRegistry for ClosingRegistry {
            async fn node_for_pin(&self, _pin: String) -> Option<NodeId> {
                self.asked.fetch_add(1, Ordering::SeqCst);
                State::close_local_sessions(&self.services.state, &self.scope).await;
                Some(self.services.cluster.node_id)
            }
        }

        // The listener has a certificate for browsers too.
        let public = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let public = TlsCertificateAndPrivateKey {
            certificate: TlsCertificateBundle::from_bytes(public.cert.pem().into_bytes()).unwrap(),
            private_key: TlsPrivateKey::from_bytes(public.signing_key.serialize_pem().into_bytes())
                .unwrap(),
        };
        let configs =
            ClusterAwareTlsConfigs::new(vec![public], peer, || Box::pin(async { Ok(false) }))
                .unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let port = port_of(&tcp);
        let asked = Arc::new(AtomicUsize::new(0));
        let registry = ClosingRegistry {
            services: services.clone(),
            scope,
            asked: asked.clone(),
        };
        let acceptor = cluster_aware_tls_acceptor(tcp, false, configs, Arc::new(registry));
        let echo = poem::endpoint::make(|req: Request| async move {
            if !req.headers().contains_key(poem::http::header::UPGRADE) {
                return Ok(poem::http::StatusCode::CREATED.into_response());
            }
            let ws = WebSocket::from_request_without_body(&req).await?;
            let greets = req.uri().path() == GREETING_PATH;
            let echo = ws.on_upgrade(move |mut socket| async move {
                if greets {
                    let _ = socket.send(PoemMessage::text("hello")).await;
                }
                while let Some(Ok(message)) = socket.next().await {
                    if socket.send(message).await.is_err() {
                        break;
                    }
                }
            });
            Ok::<_, poem::Error>(echo.into_response())
        });
        tokio::spawn(Server::new_with_acceptor(acceptor).run(echo));
        (port, asked)
    }

    fn port_of(acceptor: &impl poem::listener::Acceptor) -> u16 {
        acceptor
            .local_addr()
            .into_iter()
            .find_map(|addr| addr.0.as_socket_addr().map(|addr| addr.port()))
            .unwrap()
    }

    /// What a browser gets that opens a WebSocket from the browser session
    /// `browser_session` of the user `user_id`, which this node passes to a peer
    /// ([`echoing_peer`] with `scope`), to show the session `shown`. And the
    /// count of the peer's connections.
    async fn through_a_peer(
        services: &warpgate_core::Services,
        user_id: UserId,
        browser_session: UserSessionId,
        shown: UserSessionId,
        scope: warpgate_core::SessionsFilter,
    ) -> (
        Result<BrowserSocket, tokio_tungstenite::tungstenite::Error>,
        Arc<AtomicUsize>,
    ) {
        use warpgate_core::cluster::Cluster;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        // Its certificate is of the same CA.
        let peer = Cluster::new(services.db.clone(), 0).await.unwrap();
        let (peer_port, asked) = echoing_peer(services, &peer.tls_identity, scope).await;
        let pin = peer.tls_identity.spki_sha256_hex.clone();
        let origin = Origin {
            user_id,
            browser_session,
            ends_at: None,
        };
        let port = forwarding_node(
            services,
            origin,
            shown,
            peer_port,
            pin,
            BeforeRelay::Nothing,
        )
        .await;
        let browser = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/")).await;
        (browser.map(|(socket, _)| socket), asked)
    }

    /// What happens at a [`forwarding_node`] once the peer has opened its side of
    /// a WebSocket, before the browser is answered.
    #[derive(Clone, Copy, Debug)]
    enum BeforeRelay {
        Nothing,
        /// The node is told of a close of this session.
        Told(UserSessionId),
        /// This session ends in the database, and the node is not told.
        EndedInDb(UserSessionId),
        /// The same, as a session ends by itself.
        EndedByItself(UserSessionId),
    }

    /// The browser session a request comes from.
    #[derive(Clone, Copy)]
    struct Origin {
        user_id: UserId,
        browser_session: UserSessionId,
        ends_at: Option<std::time::SystemTime>,
    }

    /// The port of a node that passes every request, as one from `origin`, to
    /// the peer at `peer_port` whose certificate has `pin`: a WebSocket to show
    /// the session `shown`, with `before_relay`, and any other as it is.
    async fn forwarding_node(
        services: &warpgate_core::Services,
        origin: Origin,
        shown: UserSessionId,
        peer_port: u16,
        pin: String,
        before_relay: BeforeRelay,
    ) -> u16 {
        use std::time::Duration;

        use poem::listener::{Listener, TcpListener};
        use poem::session::Session;
        use poem::web::websocket::WebSocket;
        use poem::{FromRequest, Request, Server};
        use warpgate_common_http::SessionKeepalive;
        use warpgate_core::cluster::RemoteNode;
        use warpgate_core::{SessionsFilter, State};
        use warpgate_db_entities::HttpSession;

        use crate::api::test_support::{context, user_token_for};

        let ctx = context(services, user_token_for("alice", origin.user_id)).await;
        let tcp = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let port = port_of(&tcp);
        let forward = poem::endpoint::make(move |mut req: Request| {
            let (ctx, pin) = (ctx.clone(), pin.clone());
            async move {
                let session = Session::default();
                session.set(HttpSession::SESSION_ID_DATA_KEY, origin.browser_session);
                req.extensions_mut().insert(session);
                let keepalive = SessionKeepalive::new(Arc::new(()));
                req.set_data(keepalive.ending_at(origin.ends_at));
                let owner = RemoteNode {
                    address: format!("127.0.0.1:{peer_port}"),
                    tls_spki_sha256: Some(pin),
                };
                if !req.headers().contains_key(poem::http::header::UPGRADE) {
                    let identity = if req.uri().path() == LOGIN_PATH {
                        super::ForwardIdentity::PendingLogin
                    } else {
                        super::ForwardIdentity::User(&ctx.auth)
                    };
                    return super::forward_http_inner(
                        ctx.services(),
                        &req,
                        "/",
                        owner,
                        identity,
                        None,
                    )
                    .await;
                }
                let ws = WebSocket::from_request_without_body(&req).await?;
                let answer = super::forward_websocket(
                    &ctx,
                    &req,
                    ws,
                    owner,
                    super::ForwardedWebSocket::Client(shown),
                )
                .await?;
                match before_relay {
                    BeforeRelay::Nothing => {}
                    BeforeRelay::Told(id) => {
                        let scope = SessionsFilter::Sessions { ids: vec![id] };
                        State::close_local_sessions(&ctx.services().state, &scope).await;
                    }
                    BeforeRelay::EndedInDb(id) => end_in_db(&ctx.services().db, id).await,
                    BeforeRelay::EndedByItself(id) => {
                        let db = &ctx.services().db;
                        warpgate_core::user_sessions::mark_ended_including_target_sessions(db, id)
                            .await
                            .unwrap();
                    }
                }
                Ok(answer)
            }
        });
        // It has no limit on the time a request takes.
        let server = Server::new_with_acceptor(tcp).idle_timeout(Duration::from_secs(3600));
        tokio::spawn(server.run(forward));
        port
    }

    /// What a browser asks a [`forwarding_node`] for.
    #[derive(Clone, Copy, Debug)]
    enum Asked {
        WebSocket,
        Plain,
        Login,
    }

    /// The head of the answer of the node at `port`, in lower case.
    async fn answer_of(port: u16, asked: Asked) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upgrade = match asked {
            Asked::WebSocket => {
                "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            }
            Asked::Plain | Asked::Login => "",
        };
        let path = if matches!(asked, Asked::Login) {
            LOGIN_PATH
        } else {
            "/"
        };
        let mut browser = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{upgrade}\r\n");
        browser.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        while !answer.windows(4).any(|w| w == b"\r\n\r\n") {
            let read = browser.read_buf(&mut answer).await.unwrap();
            assert!(read > 0, "hung up without an answer");
        }
        String::from_utf8_lossy(&answer).to_lowercase()
    }

    /// A sign-in as another user ends the browser's earlier sign-in on the peer,
    /// which tells this node of it before it answers. The browser gets the peer's
    /// answer all the same, and only for a step of a login.
    #[tokio::test]
    async fn a_login_step_that_ends_its_own_browser_session_gets_the_peers_answer() {
        use warpgate_core::SessionsFilter;
        use warpgate_core::cluster::Cluster;

        use crate::api::test_support::{insert_session_of, services, setup_db};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let peer = Cluster::new(db.clone(), 0).await.unwrap();
        for (asked, status) in [(Asked::Login, "201"), (Asked::Plain, "410")] {
            let user_id = UserId(Uuid::new_v4());
            let browser_session = insert_session_of(&db, user_id, &[]).await;
            let scope = SessionsFilter::Sessions {
                ids: vec![browser_session],
            };
            let (peer_port, _) = echoing_peer(&services, &peer.tls_identity, scope).await;
            let origin = Origin {
                user_id,
                browser_session,
                ends_at: None,
            };
            let port = forwarding_node(
                &services,
                origin,
                UserSessionId(Uuid::new_v4()),
                peer_port,
                peer.tls_identity.spki_sha256_hex.clone(),
                BeforeRelay::Nothing,
            )
            .await;
            let answer = answer_of(port, asked).await;
            assert!(
                answer.starts_with(&format!("http/1.1 {status}")),
                "{asked:?}: {answer}"
            );
        }
    }

    /// A session that ends while the peer has taken the connection and says
    /// nothing: the browser gets a 410, and the connection to the peer is cut, so
    /// that nothing is opened there afterwards.
    #[tokio::test]
    async fn a_session_that_ends_before_the_peer_answers_gets_a_410() {
        use std::time::{Duration, SystemTime};

        use tokio::io::AsyncReadExt;
        use warpgate_core::{SessionsFilter, State};

        use crate::api::test_support::{insert_session_of, services, setup_db};

        #[derive(Clone, Copy, Debug)]
        enum End {
            Shown,
            BrowserSession,
            User,
            Lifetime,
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let case = async |asked, end| {
            let origin = Origin {
                user_id: UserId(Uuid::new_v4()),
                browser_session: UserSessionId(Uuid::new_v4()),
                ends_at: matches!(end, End::Lifetime)
                    .then(|| SystemTime::now() + Duration::from_millis(500)),
            };
            let origin = Origin {
                browser_session: insert_session_of(&db, origin.user_id, &[]).await,
                ..origin
            };
            let shown = UserSessionId(Uuid::new_v4());
            let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer_port = peer.local_addr().unwrap().port();
            let port = forwarding_node(
                &services,
                origin,
                shown,
                peer_port,
                "00".into(),
                BeforeRelay::Nothing,
            )
            .await;
            let ending = async {
                let (mut connection, _) = peer.accept().await.unwrap();
                let mut hello = [0; 5];
                connection.read_exact(&mut hello).await.unwrap();
                let sessions = |id| SessionsFilter::Sessions { ids: vec![id] };
                let scope = match end {
                    End::Shown => Some(sessions(shown)),
                    End::BrowserSession => Some(sessions(origin.browser_session)),
                    End::User => Some(SessionsFilter::User {
                        user_id: origin.user_id,
                    }),
                    End::Lifetime => None,
                };
                if let Some(scope) = scope {
                    State::close_local_sessions(&services.state, &scope).await;
                }
                connection
            };
            let (mut connection, answer) = tokio::join!(ending, answer_of(port, asked));
            assert!(answer.starts_with("http/1.1 410 "), "{answer}");
            assert!(answer.contains("cache-control: no-store"), "{answer}");
            // Ends with an error when it is reset.
            let _ = connection.read_to_end(&mut Vec::new()).await;
        };
        for (asked, end) in [
            (Asked::WebSocket, End::Shown),
            (Asked::WebSocket, End::BrowserSession),
            (Asked::WebSocket, End::User),
            (Asked::WebSocket, End::Lifetime),
            (Asked::Plain, End::BrowserSession),
            (Asked::Plain, End::User),
            (Asked::Plain, End::Lifetime),
        ] {
            // Less than the peer has to open its side.
            tokio::time::timeout(super::NOTIFICATION_TIMEOUT / 2, case(asked, end))
                .await
                .unwrap_or_else(|_| panic!("{asked:?}, {end:?}: goes on"));
        }
    }

    /// A peer that takes the connection and says nothing is given up on.
    #[tokio::test]
    async fn connecting_to_a_peer_has_a_time_limit() {
        use tokio::time::Instant;
        use warpgate_core::test_clock::run_on_paused_clock;

        use crate::api::test_support::{insert_session_of, services, setup_db};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let user_id = UserId(Uuid::new_v4());
        let origin = Origin {
            user_id,
            browser_session: insert_session_of(&db, user_id, &[]).await,
            ends_at: None,
        };
        // Its queue takes connections.
        let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_port = peer.local_addr().unwrap().port();
        let shown = UserSessionId(Uuid::new_v4());
        let port = forwarding_node(
            &services,
            origin,
            shown,
            peer_port,
            "00".into(),
            BeforeRelay::Nothing,
        )
        .await;
        for asked in [Asked::WebSocket, Asked::Plain] {
            let (answer, took) = run_on_paused_clock(&db, async move {
                let started = Instant::now();
                (answer_of(port, asked).await, started.elapsed())
            })
            .await;
            assert!(answer.starts_with("http/1.1 502 "), "{asked:?}: {answer}");
            assert!(took >= super::NOTIFICATION_TIMEOUT, "{asked:?}: {took:?}");
        }
    }

    type BrowserSocket = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// A session that is closed while the peer is still being connected to: the
    /// answer is a 410 if the WebSocket was to show that session, or was asked
    /// for from it, or if all of the user's were closed. It opens when another
    /// one was closed.
    #[tokio::test]
    async fn a_close_while_the_peer_is_connected_to_opens_no_websocket() {
        use std::time::Duration;

        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{Error, Message};
        use warpgate_core::SessionsFilter;

        use crate::api::test_support::{insert_session_of, services, setup_db};

        #[derive(Clone, Copy, Debug)]
        enum Closed {
            Shown,
            BrowserSession,
            User,
            Another,
        }

        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let case = async |closed| {
            let user_id = UserId(Uuid::new_v4());
            let browser_session = insert_session_of(&db, user_id, &[]).await;
            let shown = UserSessionId(Uuid::new_v4());
            let sessions = |id| SessionsFilter::Sessions { ids: vec![id] };
            let scope = match closed {
                Closed::Shown => sessions(shown),
                Closed::BrowserSession => sessions(browser_session),
                Closed::User => SessionsFilter::User { user_id },
                Closed::Another => sessions(UserSessionId(Uuid::new_v4())),
            };
            let (browser, asked) =
                through_a_peer(&services, user_id, browser_session, shown, scope).await;
            assert_eq!(asked.load(Ordering::SeqCst), 1);
            if matches!(closed, Closed::Another) {
                let mut browser = browser.unwrap();
                // For longer than a closed one gets.
                tokio::time::sleep(super::CLOSED_SESSION_GRACE).await;
                browser.send(Message::text("still here")).await.unwrap();
                let echo = browser.next().await.unwrap().unwrap();
                assert_eq!(echo, Message::text("still here"));
            } else {
                let Err(Error::Http(answer)) = browser else {
                    panic!("{closed:?}: {browser:?}");
                };
                assert_eq!(answer.status(), 410, "{closed:?}");
            }
        };
        for closed in [
            Closed::Shown,
            Closed::BrowserSession,
            Closed::User,
            Closed::Another,
        ] {
            tokio::time::timeout(Duration::from_secs(20), case(closed))
                .await
                .unwrap_or_else(|_| panic!("{closed:?}: the WebSocket goes on"));
        }
    }

    /// A session that ends once the peer has opened its side, but before the
    /// relay starts: the browser gets nothing of what the peer has said, not even
    /// for the time an open WebSocket is left.
    #[tokio::test]
    async fn a_session_that_ends_before_the_relay_starts_leaves_the_browser_nothing() {
        use std::time::Duration;

        use futures::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        use warpgate_core::SessionsFilter;
        use warpgate_core::cluster::Cluster;

        use crate::api::test_support::{services, setup_db};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let peer = Cluster::new(db.clone(), 0).await.unwrap();
        let nothing = SessionsFilter::Sessions { ids: vec![] };
        let (peer_port, _) = echoing_peer(&services, &peer.tls_identity, nothing).await;
        let user_id = UserId(Uuid::new_v4());
        let (shown, told) = two_sessions(&db, user_id).await;
        let (ended_in_db, open) = two_sessions(&db, user_id).await;
        for (browser_session, before_relay) in [
            (open, BeforeRelay::Nothing),
            (told, BeforeRelay::Told(told)),
            (open, BeforeRelay::Told(shown)),
            (ended_in_db, BeforeRelay::EndedInDb(ended_in_db)),
        ] {
            let origin = Origin {
                user_id,
                browser_session,
                ends_at: None,
            };
            let pin = peer.tls_identity.spki_sha256_hex.clone();
            let port =
                forwarding_node(&services, origin, shown, peer_port, pin, before_relay).await;
            let url = format!("ws://127.0.0.1:{port}{GREETING_PATH}");
            let (mut browser, _) = tokio_tungstenite::connect_async(url).await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(20), browser.next())
                .await
                .unwrap_or_else(|_| panic!("{before_relay:?}: neither a message nor the end"));
            if matches!(before_relay, BeforeRelay::Nothing) {
                assert_eq!(got.unwrap().unwrap(), Message::text("hello"));
            } else {
                assert!(!matches!(got, Some(Ok(_))), "{before_relay:?}: {got:?}");
            }
        }
    }

    /// A session shown that ends in the database just before the relay starts, which
    /// this node is not told of. When it was closed, on its own or with the browser session
    /// it was opened from, the browser gets nothing. When it ended by itself, what the peer
    /// says goes to the browser.
    #[tokio::test]
    async fn a_shown_session_may_say_why_unless_it_was_closed() {
        use std::time::Duration;

        use futures::StreamExt;
        use sea_orm::ActiveModelTrait;
        use sea_orm::ActiveValue::Set;
        use tokio_tungstenite::tungstenite::Message;
        use warpgate_core::cluster::Cluster;
        use warpgate_core::{SessionsFilter, user_sessions};
        use warpgate_db_entities::UserSession;

        use crate::api::test_support::{services, setup_db};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let peer = Cluster::new(db.clone(), 0).await.unwrap();
        let nothing = SessionsFilter::Sessions { ids: vec![] };
        let (peer_port, _) = echoing_peer(&services, &peer.tls_identity, nothing).await;
        let user_id = UserId(Uuid::new_v4());
        for ends in [
            |_, browser_session| BeforeRelay::EndedInDb(browser_session),
            |shown, _| BeforeRelay::EndedInDb(shown),
            |shown, _| BeforeRelay::EndedByItself(shown),
        ] {
            let (shown, browser_session) = two_sessions(&db, user_id).await;
            UserSession::ActiveModel {
                id: Set(shown),
                opened_from: Set(Some(browser_session)),
                ..Default::default()
            }
            .update(&db)
            .await
            .unwrap();
            let origin = Origin {
                user_id,
                browser_session,
                ends_at: None,
            };
            let pin = peer.tls_identity.spki_sha256_hex.clone();
            let before_relay: BeforeRelay = ends(shown, browser_session);
            let port =
                forwarding_node(&services, origin, shown, peer_port, pin, before_relay).await;
            let url = format!("ws://127.0.0.1:{port}{GREETING_PATH}");
            let (mut browser, _) = tokio_tungstenite::connect_async(url).await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(20), browser.next())
                .await
                .expect("neither a message nor the end");
            assert!(!user_sessions::all_open(&db, &[shown]).await.unwrap());
            if matches!(before_relay, BeforeRelay::EndedByItself(_)) {
                assert_eq!(got.unwrap().unwrap(), Message::text("hello"));
            } else {
                assert!(!matches!(got, Some(Ok(_))), "{before_relay:?}: {got:?}");
            }
        }
    }

    /// The same for a browser session that is at the end of its lifetime.
    #[tokio::test]
    async fn a_browser_session_at_its_end_starts_no_relay() {
        use std::time::{Duration, SystemTime};

        use crate::api::test_support::{services, setup_db};

        let db = setup_db().await;
        let services = services(&db, &[]).await;
        for (ends_at, open) in [
            (SystemTime::now() - Duration::from_secs(1), false),
            (SystemTime::now() + Duration::from_secs(3600), true),
        ] {
            let closes = services.state.lock().await.watch_closes();
            let mut watch =
                super::SessionWatch::new(closes, db.clone(), None, None, None, Some(ends_at));
            assert_eq!(watch.is_open().await, open);
        }
    }

    /// A browser session that is closed already, or whose row is gone, opens no
    /// WebSocket to a peer.
    #[tokio::test]
    async fn a_closed_browser_session_opens_no_websocket_to_a_peer() {
        use tokio_tungstenite::tungstenite::Error;
        use warpgate_core::SessionsFilter;

        use crate::api::test_support::{insert_session_of, services, setup_db};

        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let user_id = UserId(Uuid::new_v4());
        let closed = insert_session_of(&db, user_id, &[]).await;
        let sessions = |id| SessionsFilter::Sessions { ids: vec![id] };
        sessions(closed).revoke(&db).await.unwrap();
        for browser_session in [closed, UserSessionId(Uuid::new_v4())] {
            let shown = UserSessionId(Uuid::new_v4());
            let nothing = SessionsFilter::Sessions { ids: vec![] };
            let (browser, asked) =
                through_a_peer(&services, user_id, browser_session, shown, nothing).await;
            let Err(Error::Http(answer)) = browser else {
                panic!("{browser:?}");
            };
            assert_eq!(answer.status(), 410);
            assert_eq!(asked.load(Ordering::SeqCst), 0, "the peer was asked");
        }
    }

    /// A close that this node is told of just before the watch begins is not
    /// among those it watches, but the rows show it, as they are read after that.
    #[tokio::test]
    async fn a_close_just_before_the_watch_begins_is_seen_in_the_rows() {
        use std::pin::pin;
        use std::time::Duration;

        use poem::Request;
        use poem::session::Session;
        use warpgate_core::{SessionsFilter, State};
        use warpgate_db_entities::HttpSession;

        use crate::api::test_support::{insert_session_of, services, setup_db};

        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let user_id = UserId(Uuid::new_v4());
        let browser_session = insert_session_of(&db, user_id, &[]).await;
        let session = Session::default();
        session.set(HttpSession::SESSION_ID_DATA_KEY, browser_session);
        let mut req = Request::default();
        req.extensions_mut().insert(session);

        // The close and then the watch wait for the state, in this order.
        let state = services.state.lock().await;
        let scope = SessionsFilter::Sessions {
            ids: vec![browser_session],
        };
        let mut close = pin!(State::close_local_sessions(&services.state, &scope));
        assert!(futures::poll!(&mut close).is_pending());
        let mut start = pin!(super::SessionWatch::start(
            &services,
            &req,
            None,
            Some(user_id)
        ));
        // Long enough to read the rows, if that came first.
        let early = tokio::time::timeout(Duration::from_millis(300), &mut start).await;
        assert!(early.is_err(), "began without the state");
        // As for every close, the row ends before anyone is told.
        end_in_db(&db, browser_session).await;
        drop(state);
        close.await;

        let Err(error) = start.await else {
            panic!("the close was not seen");
        };
        assert_eq!(error.into_response().status(), 410);
    }

    /// A browser that reads nothing, and a peer whose messages fill all there is
    /// between them: a close of the session, told to this node by its scope,
    /// ends both connections within the grace, and one of another session does
    /// not.
    #[tokio::test]
    async fn a_closed_session_ends_a_forwarded_websocket_that_waits() {
        use std::time::Duration;

        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        use warpgate_core::{SessionsFilter, State};

        let user_id = UserId(Uuid::from_u128(1));
        let shown = UserSessionId(Uuid::from_u128(2));
        let browser_session = UserSessionId(Uuid::from_u128(3));
        let sessions = |id| SessionsFilter::Sessions { ids: vec![id] };
        let services =
            crate::api::test_support::services(&crate::api::test_support::setup_db().await, &[])
                .await;
        // From here on time passes only when nothing can go on, so a busy machine
        // does not end a wait early.
        tokio::time::pause();
        let test = async {
            for scope in [
                sessions(shown),
                sessions(browser_session),
                SessionsFilter::User { user_id },
            ] {
                let (mut browser, mut peer, forwarded) =
                    forwarded(&services, shown, Some(browser_session), user_id).await;

                // Until nothing more is taken.
                let message = || Message::Binary(vec![0; 1 << 20].into());
                while tokio::time::timeout(Duration::from_millis(500), peer.send(message()))
                    .await
                    .is_ok_and(|sent| sent.is_ok())
                {}
                let other = UserSessionId(Uuid::from_u128(4));
                State::close_local_sessions(&services.state, &sessions(other)).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(!forwarded.is_finished(), "ended with another session");

                State::close_local_sessions(&services.state, &scope).await;
                tokio::time::timeout(super::CLOSED_SESSION_GRACE * 2, forwarded)
                    .await
                    .unwrap_or_else(|_| panic!("still open after {scope:?}"))
                    .unwrap();
                assert!(peer.send(message()).await.is_err(), "the peer's side");
                assert!(
                    !matches!(browser.next().await, Some(Ok(_))),
                    "the browser got a message after the end"
                );
            }
        };
        tokio::time::timeout(Duration::from_secs(30), test)
            .await
            .expect("does not end");
    }

    /// When its session is closed, the browser still gets what the peer sends
    /// to say why, its close frame included, and the peer gets nothing that the
    /// browser sends from then on.
    #[tokio::test]
    async fn a_closed_session_still_says_why_and_takes_no_more_input() {
        use std::time::Duration;

        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        use warpgate_core::{SessionsFilter, State};

        let user_id = UserId(Uuid::from_u128(1));
        let shown = UserSessionId(Uuid::from_u128(2));
        let services =
            crate::api::test_support::services(&crate::api::test_support::setup_db().await, &[])
                .await;
        // Here too a busy machine does not end a wait early.
        tokio::time::pause();
        let test = async {
            let (mut browser, mut peer, forwarded) =
                forwarded(&services, shown, None, user_id).await;
            browser.send(Message::text("before")).await.unwrap();
            assert_eq!(peer.next().await.unwrap().unwrap(), Message::text("before"));

            let scope = SessionsFilter::Sessions { ids: vec![shown] };
            State::close_local_sessions(&services.state, &scope).await;
            // The forwarding task has seen it.
            tokio::time::sleep(Duration::from_millis(50)).await;
            browser.send(Message::text("after")).await.unwrap();
            // Not at the same moment: the owner node may be a little behind.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let close = Message::Close(Some(CloseFrame {
                code: 4001u16.into(),
                reason: "closed".into(),
            }));
            peer.send(Message::text("why")).await.unwrap();
            peer.send(close.clone()).await.unwrap();
            assert_eq!(browser.next().await.unwrap().unwrap(), Message::text("why"));
            assert_eq!(browser.next().await.unwrap().unwrap(), close);

            while let Some(Ok(message)) = peer.next().await {
                assert!(message.is_close(), "the peer got {message:?}");
            }
            forwarded.await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(30), test)
            .await
            .expect("does not end");
    }

    /// Two sessions of the user `user_id` with their rows: one to be shown, and
    /// the browser session.
    async fn two_sessions(
        db: &sea_orm::DatabaseConnection,
        user_id: UserId,
    ) -> (UserSessionId, UserSessionId) {
        use crate::api::test_support::insert_session_of;

        (
            insert_session_of(db, user_id, &[]).await,
            insert_session_of(db, user_id, &[]).await,
        )
    }

    /// Ends the row of the session `id`, which no node is told of.
    async fn end_in_db(db: &sea_orm::DatabaseConnection, id: UserSessionId) {
        let scope = warpgate_core::SessionsFilter::Sessions { ids: vec![id] };
        scope.revoke(db).await.unwrap();
    }

    /// A session that has ended in the database, without this node being told:
    /// its WebSocket through the peer ends at the next look at the rows, and one
    /// of another session goes on.
    #[tokio::test]
    async fn a_session_ended_in_the_database_ends_a_forwarded_websocket() {
        use tokio::time::{sleep, timeout};
        use warpgate_core::test_clock::run_on_paused_clock;

        use crate::api::test_support::{services, setup_db};

        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let test_db = db.clone();
        run_on_paused_clock(&db, async move {
            for ends_shown in [true, false] {
                let user_id = UserId(Uuid::new_v4());
                let (shown, browser_session) = two_sessions(&test_db, user_id).await;
                let (other, _) = two_sessions(&test_db, user_id).await;
                let (_browser, _peer, forwarded) =
                    forwarded(&services, shown, Some(browser_session), user_id).await;

                end_in_db(&test_db, other).await;
                sleep(REAP_INTERVAL * 2).await;
                assert!(!forwarded.is_finished(), "ended with another session");

                let ended = if ends_shown { shown } else { browser_session };
                end_in_db(&test_db, ended).await;
                timeout(REAP_INTERVAL * 2, forwarded)
                    .await
                    .unwrap_or_else(|_| panic!("goes on, ends_shown: {ends_shown}"))
                    .unwrap();
            }
        })
        .await;
    }

    /// While the rows cannot be read, a forwarded WebSocket goes on; afterwards
    /// they count again.
    #[tokio::test]
    async fn a_database_error_does_not_end_a_forwarded_websocket() {
        use futures::{SinkExt, StreamExt};
        use sea_orm::ConnectionTrait;
        use tokio::time::{sleep, timeout};
        use tokio_tungstenite::tungstenite::Message;
        use warpgate_core::test_clock::run_on_paused_clock;

        use crate::api::test_support::{services, setup_db};

        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let test_db = db.clone();
        run_on_paused_clock(&db, async move {
            let user_id = UserId(Uuid::new_v4());
            let (shown, browser_session) = two_sessions(&test_db, user_id).await;
            let (mut browser, mut peer, forwarded) =
                forwarded(&services, shown, Some(browser_session), user_id).await;
            let rename = async |from, to| {
                test_db
                    .execute_unprepared(&format!("ALTER TABLE {from} RENAME TO {to}"))
                    .await
                    .unwrap();
            };
            rename("user_sessions", "away").await;
            sleep(REAP_INTERVAL * 3).await;
            rename("away", "user_sessions").await;
            browser.send(Message::text("still here")).await.unwrap();
            let got = peer.next().await.unwrap().unwrap();
            assert_eq!(got, Message::text("still here"));

            end_in_db(&test_db, browser_session).await;
            timeout(REAP_INTERVAL * 2, forwarded)
                .await
                .expect("goes on after the error")
                .unwrap();
        })
        .await;
    }

    /// A session that is over by itself ends in the database too: a browser that
    /// takes long still gets what the peer sent before it closed. The end of the
    /// browser session counts all the same.
    #[tokio::test]
    async fn the_end_of_a_shown_session_leaves_its_last_messages_time() {
        use futures::{SinkExt, StreamExt};
        use tokio::time::{sleep, timeout};
        use tokio_tungstenite::tungstenite::Message;
        use warpgate_core::test_clock::run_on_paused_clock;

        use crate::api::test_support::{services, setup_db};

        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let test_db = db.clone();
        run_on_paused_clock(&db, async move {
            for ends_browser_session in [false, true] {
                let user_id = UserId(Uuid::new_v4());
                let (shown, browser_session) = two_sessions(&test_db, user_id).await;
                let (mut browser, mut peer, forwarded) =
                    forwarded(&services, shown, Some(browser_session), user_id).await;
                // More than the connection to the browser holds.
                let last = Message::text("x".repeat(100_000));
                peer.send(last.clone()).await.unwrap();
                peer.send(Message::Close(None)).await.unwrap();
                end_in_db(&test_db, shown).await;
                sleep(REAP_INTERVAL * 3).await;
                if ends_browser_session {
                    end_in_db(&test_db, browser_session).await;
                    timeout(REAP_INTERVAL * 2, forwarded)
                        .await
                        .expect("goes on after the browser session")
                        .unwrap();
                } else {
                    assert_eq!(browser.next().await.unwrap().unwrap(), last);
                    assert!(browser.next().await.unwrap().unwrap().is_close());
                }
            }
        })
        .await;
    }

    #[test]
    fn should_forward_drops_connection_listed_headers() {
        let mut headers = HeaderMap::new();
        headers.append(
            poem::http::header::CONNECTION,
            "close, X-Hop-One".parse().unwrap(),
        );
        headers.append("x-hop-one", "1".parse().unwrap());
        headers.append("x-other", "1".parse().unwrap());
        let filter = ForwardFilter::new(&headers);
        assert!(!should_forward_with(
            &filter,
            &HeaderName::from_static("x-hop-one")
        ));
        assert!(should_forward_with(
            &filter,
            &HeaderName::from_static("x-other")
        ));
    }
}
