use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use futures::{Sink, Stream, StreamExt, TryStreamExt};
use poem::web::Data;
use poem::web::websocket::{WebSocket, WebSocketStream};
use poem::{Body, IntoResponse, Request, Response, handler};
use reqwest_websocket::{Upgrade, Upgraded};
use serde::Deserialize;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_tungstenite::tungstenite;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, warn};
use url::Url;
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::helpers::logging::variant_name;
use warpgate_common::helpers::websocket::{
    TungsteniteCompatibleWebsocketMessage, pump_websockets, served_websocket_config,
    websocket_write_buffer_limit,
};
use warpgate_common::http_headers::ForwardFilter;
use warpgate_common::{
    KubernetesImpersonation, Target, TargetKubernetesOptions, TargetOptions, TargetSessionId,
    WarpgateError,
};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::logging::{
    get_client_ip, log_request_error, log_request_result, span_for_request, upstream_uri_for_log,
};
use warpgate_common_http::{
    UpstreamBody, buffer_response, is_same_authority_location, passthrough_accept_encoding,
    read_body_limited_with_timeout,
};
use warpgate_core::logging::KubernetesAuditSubject;
use warpgate_core::recordings::{
    RecordingOwner, SessionRecordings, TerminalRecorder, TerminalRecordingStreamId,
};
use warpgate_core::{ConfigProvider, ScreenRoom, Services, WarpgateServerHandle};

use crate::audit::{
    PendingRun, StreamOperation, classify_node_run, classify_pod_write, classify_stream,
};
use crate::correlator::{
    KubernetesTargetSession, RequestCorrelator, SessionApiRecording, SessionTarget,
    correlated_authorization,
};
use crate::recording::{
    KubernetesRecorder, SessionRecordingMetadata, UnansweredRequest,
    decode_response_body_for_recording,
};
use crate::server::UpstreamClientCache;
use crate::server::auth::{
    KubernetesIdentity, authenticate_kubernetes_user, create_authenticated_client,
    resolve_kubernetes_target, unauthorized, url_for_log,
};

/// The kube-apiserver's hardcoded cap on a write request body (twice etcd's
/// 1.5 MiB request limit). The apiserver does not apply it to `.../proxy`
/// subresources; this does.
const MAX_REQUEST_BODY_BYTES: usize = 3 * 1024 * 1024;

/// Responses up to this size are buffered. Larger ones are streamed and
/// recorded without their body. The limit equals [`MAX_REQUEST_BODY_BYTES`]
/// because a write usually returns the object it was sent. It applies to the
/// body as received, which may be gzip-encoded: responses are not decoded on
/// their way to the client. A recording stores the decoded body only if that
/// also fits the limit.
const MAX_BUFFERED_RESPONSE_BYTES: usize = 3 * 1024 * 1024;

fn is_impersonation_header(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("impersonate-")
}

/// The `Impersonate-*` headers to send upstream. No other path may carry one
/// to the cluster.
fn upstream_impersonation_headers(
    mode: KubernetesImpersonation,
    client_headers: &http::HeaderMap,
    username: &str,
) -> Result<http::HeaderMap, WarpgateError> {
    let mut headers = http::HeaderMap::new();
    match mode {
        KubernetesImpersonation::Off => {}
        KubernetesImpersonation::AllowAll => {
            for (name, value) in client_headers {
                if is_impersonation_header(name.as_str()) {
                    headers.append(name.clone(), value.clone());
                }
            }
        }
        KubernetesImpersonation::WarpgateUsername => {
            headers.insert(
                "impersonate-user",
                // Not `from_str`: that rejects the non-ASCII usernames the cluster
                // accepts as UTF-8.
                http::HeaderValue::from_bytes(username.as_bytes())
                    .context("username as a header value")?,
            );
        }
    }
    Ok(headers)
}

/// A target that is sent the user's name ([`TargetOptions::acts_as_the_user`])
/// acts for that user, so a ticket opens it only while the user it stands for may
/// use the target by a role of their own. Asked on every request, twice: before
/// the ticket's use is spent or a session is opened, and again once the session is
/// admitted, which can take as long as an administrator takes to approve it. What
/// runs already is ended by `Services::close_sessions_no_longer_authorised`.
/// `ticket` is `None` for a request made without one.
async fn check_ticket_may_use_name(
    ticket: Option<(Uuid, &AuthStateUserInfo)>,
    target: &Target,
    services: &Services,
) -> poem::Result<()> {
    let Some((ticket_id, user)) = ticket else {
        return Ok(());
    };
    if !target.options.acts_as_the_user() {
        return Ok(());
    }
    if services
        .config_provider
        .authorize_target_by_id(user.id, target.id)
        .await?
    {
        return Ok(());
    }
    warn!(
        %ticket_id,
        username = %user.username,
        target = %target.name,
        "Refusing a Kubernetes request with a ticket: the target is sent the user's name, and the ticket's user has no role on it"
    );
    Err(poem::Error::from_string(
        "Forbidden: this target acts under the user's name, and this ticket's user has no role that allows the target",
        http::StatusCode::FORBIDDEN,
    ))
}

/// One entry per header name, repeated values comma-joined: the form headers
/// take in a recording and in an audit event.
fn combined_header_values<C: FromIterator<(String, String)>>(headers: &http::HeaderMap) -> C {
    headers
        .keys()
        .map(|name| {
            let values = headers
                .get_all(name)
                .iter()
                .map(|value| String::from_utf8_lossy(value.as_bytes()))
                .collect::<Vec<_>>()
                .join(", ");
            (name.to_string(), values)
        })
        .collect()
}

/// Copy of `headers` without the ones whose values are secrets, for recording
/// and logging.
fn redact_headers(headers: &http::HeaderMap) -> http::HeaderMap {
    let mut redacted = headers.clone();
    redacted.remove(http::header::AUTHORIZATION);
    redacted.remove(http::header::COOKIE);
    redacted
}

fn is_request_header_auth_header(name: &http::HeaderName) -> bool {
    name.as_str().starts_with("x-remote-")
}

/// The client's headers that may go upstream. `Impersonate-*` is never among
/// them: see [`upstream_impersonation_headers`].
fn forwardable_request_headers(client_headers: &http::HeaderMap) -> http::HeaderMap {
    let filter = ForwardFilter::new(client_headers);
    let mut headers = http::HeaderMap::new();
    for (name, value) in client_headers {
        if is_impersonation_header(name.as_str()) || is_request_header_auth_header(name) {
            continue;
        }
        // Still forward Accept-Encoding to allow for chunked encoding
        if !filter.allows(name) && name != http::header::ACCEPT_ENCODING {
            continue;
        }
        let mut value = value.clone();
        if name == http::header::ACCEPT
            && let Ok(accept) = value.to_str()
        {
            let accept = accept
                .split(',')
                .map(str::trim)
                .filter(|s| *s != "application/vnd.kubernetes.protobuf") // cannot parse protobuf yet
                .collect::<Vec<_>>()
                .join(", ");
            if let Ok(accept) = http::HeaderValue::from_str(&accept) {
                value = accept;
            }
        }
        headers.append(name.clone(), value);
    }
    headers
}

/// Whether a pump failure only means a peer had already gone: a client killed
/// mid-stream drops its TCP connection without a websocket close (how a
/// `kubectl port-forward` ordinarily ends), and the close handshake itself can
/// leave one direction writing into the socket the other has just closed.
/// Neither is an error an operator needs to see.
///
/// `tungstenite`'s `AlreadyClosed` / `ConnectionClosed` are matched on text:
/// poem stringifies them into `io::Error::other` on the server side, and the
/// client side's `tungstenite` is a different version from the one this crate
/// links, so a `downcast_ref` would never match either.
fn is_peer_gone(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        if let Some(io_error) = cause.downcast_ref::<std::io::Error>() {
            return matches!(
                io_error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    // rustls reports a peer that vanished without a TLS
                    // close_notify as an unexpected EOF.
                    | std::io::ErrorKind::UnexpectedEof
            );
        }
        let text = cause.to_string();
        text.contains("Trying to work with closed connection")
            || text.contains("Connection closed normally")
    })
}

fn construct_target_url(
    req: &Request,
    api_path: &str,
    k8s_options: &TargetKubernetesOptions,
) -> Result<Url> {
    let query = req.uri().query().unwrap_or("");

    Ok(Url::parse(&if query.is_empty() {
        format!("{}{}", k8s_options.cluster_url, api_path)
    } else {
        format!("{}{}?{}", k8s_options.cluster_url, api_path, query)
    })?)
}

/// A request that has joined its session, with what the plain and the
/// websocket handler both need to proxy it
struct AdmittedRequest<'a> {
    req: &'a Request,
    /// The path exactly as the API server will see it
    api_path: &'a str,
    /// A borrow, so a handler cannot move the session into a response stream.
    /// That would keep its API recording open until the stream ends
    session: &'a KubernetesTargetSession,
    target: &'a SessionTarget,
    audit_subject: &'a KubernetesAuditSubject,
    /// The `Impersonate-*` headers to send upstream
    impersonation: http::HeaderMap,
    services: &'a Services,
    closed: CancellationToken,
    handle: Arc<Mutex<WarpgateServerHandle>>,
}

#[handler]
#[allow(clippy::too_many_arguments)]
pub async fn handle_api_request(
    ws: Option<WebSocket>,
    req: &Request,
    body: Body,
    correlator: Data<&Arc<Mutex<RequestCorrelator>>>,
    upstream_clients: Data<&UpstreamClientCache>,
    ctx: Data<&UnauthenticatedRequestContext>,
) -> Result<Response, poem::Error> {
    debug!(
        full_uri = %upstream_uri_for_log(req.uri()),
        "Handling Kubernetes API request"
    );

    // Authenticate the transport credential on every request (cheap; also enforces
    // account status). Authorization — the credential policy / web approval — is
    // resolved once per correlated session and reused, so a single `kubectl`
    // command's fan-out of requests only prompts for approval once.
    let identity = authenticate_kubernetes_user(req, ctx.services()).await?;
    // The target is resolved on every request. A session lasts up to
    // `session_max_age`, and a rename or an edited credential or URL must
    // apply to its next request
    let (target, path) = match &identity {
        // Ticket credentials select the target; the entire URI belongs to the
        // upstream API, including discovery endpoints such as /api and /version.
        KubernetesIdentity::Ticket(ticket) => (
            ticket.target().clone(),
            req.uri().path().trim_start_matches('/').to_owned(),
        ),
        KubernetesIdentity::User { .. } => {
            let (target_name, path) = named_target_path(req.uri().path())?;
            let target = resolve_kubernetes_target(ctx.services(), &target_name).await?;
            (target, path)
        }
    };

    // The path exactly as the API server will see it. The url crate resolves
    // `.` and `..` segments, so a request cannot name one pod to the audit
    // classifier and another to the cluster; the classifiers and the upstream
    // URL are all built from this one value.
    let api_path = Url::parse(&format!("http://localhost/{path}"))
        .map_err(poem::error::BadRequest)?
        .path()
        .to_owned();

    let ticket = match &identity {
        KubernetesIdentity::Ticket(ticket) => Some((ticket.id(), ticket.user_info())),
        KubernetesIdentity::User { .. } => None,
    };
    check_ticket_may_use_name(ticket, &target, ctx.services()).await?;

    let (handle, admitted, closed) =
        correlated_authorization(correlator.0, req, identity, &target, ctx.services()).await?;
    // Close may have arrived after the correlator lookup.
    if closed.is_cancelled() {
        return Err(unauthorized());
    }

    let user_session_id = handle.lock().await.user_session_id();
    let log_span = span_for_request(
        req,
        ctx.services(),
        Some(user_session_id),
        Some(admitted.user_info().username.as_str()),
    )
    .await;

    async {
        let response = async {
            // The role may have been withdrawn while the session waited for its
            // approval.
            let ticket = admitted.ticket_id().map(|id| (id, admitted.user_info()));
            check_ticket_may_use_name(ticket, &target, ctx.services()).await?;
            let target = admitted.target_for_request(target)?;

            // Built once per request and handed to both branches, so every
            // Kubernetes audit event names the same actor, session and target.
            // The *user* session id is the one the log layer keys entries by —
            // recordings key off the target session id instead, and the two
            // must not be confused.
            let impersonation = upstream_impersonation_headers(
                target.options().impersonation,
                req.headers(),
                &admitted.user_info().username,
            )?;
            let audit_subject = KubernetesAuditSubject {
                session_id: user_session_id.0,
                user_id: admitted.user_info().id,
                username: admitted.user_info().username.clone(),
                target_id: target.id,
                target_name: target.name.clone(),
                impersonation: (!impersonation.is_empty())
                    .then(|| {
                        serde_json::to_string(&combined_header_values::<BTreeMap<_, _>>(
                            &impersonation,
                        ))
                    })
                    .transpose()
                    .map_err(poem::error::InternalServerError)?,
            };

            let request = AdmittedRequest {
                req,
                api_path: &api_path,
                session: &admitted,
                target: &target,
                audit_subject: &audit_subject,
                impersonation,
                services: ctx.services(),
                closed,
                handle,
            };

            if let Some(ws) = ws {
                _handle_websocket_request_inner(request, ws)
                    .await
                    .map(IntoResponse::into_response)
                    .map_err(websocket_request_error)
            } else {
                // Not `.context(...)`: that converts the `WarpgateError` to an
                // `anyhow::Error`, which poem renders through `Display` instead
                // of `as_response()`.
                _handle_normal_request_inner(request, body, upstream_clients.0)
                    .await
                    .map(IntoResponse::into_response)
                    .map_err(|error| match error {
                        // Closed mid-request: the caller is no longer authorized.
                        WarpgateError::UserSessionEnded => unauthorized(),
                        error => poem::Error::from(error),
                    })
            }
        }
        .await;

        let client_ip = get_client_ip(req, ctx.services()).await;
        let response = response.inspect_err(|e| {
            log_request_error(req.method(), req.original_uri(), client_ip.as_deref(), e);
        })?;

        log_request_result(
            req.method(),
            req.original_uri(),
            client_ip.as_deref(),
            response.status(),
        );

        Ok(response)
    }
    .instrument(log_span)
    .await
}

/// The error a WebSocket request that was not upgraded is answered with. A
/// [`WarpgateError`] keeps its own response (HTTP 503 and its message for a
/// stream refused for want of a recording) rather than the 500 poem gives an
/// `anyhow::Error`.
fn websocket_request_error(error: anyhow::Error) -> poem::Error {
    match error.downcast::<WarpgateError>() {
        Ok(error) => poem::Error::from(error),
        Err(error) => poem::Error::from(error),
    }
}

/// Normal credentials retain the /<target>/<api-path> route. Decode only the
/// target selector; upstream paths must keep their original escaping.
fn named_target_path(path: &str) -> poem::Result<(String, String)> {
    let (target, path) = path
        .strip_prefix('/')
        .and_then(|p| p.split_once('/'))
        .filter(|(target, _)| !target.is_empty())
        .ok_or_else(|| poem::Error::from_status(poem::http::StatusCode::NOT_FOUND))?;
    let target = percent_encoding::percent_decode_str(target)
        .decode_utf8()
        .map_err(|_| poem::Error::from_status(poem::http::StatusCode::BAD_REQUEST))?;
    Ok((target.into_owned(), path.to_owned()))
}

/// Ends `upstream` with an error once the session closes, so the client sees a
/// truncated body rather than a clean end. Holds the session handle so the
/// session stays open for as long as the stream does, even past its correlator
/// entry.
fn end_on_close<S>(
    upstream: S,
    closed: CancellationToken,
    handle: Arc<Mutex<WarpgateServerHandle>>,
) -> impl futures::Stream<Item = std::io::Result<bytes::Bytes>> + Send + 'static
where
    S: futures::Stream<Item = std::io::Result<bytes::Bytes>> + Unpin + Send + 'static,
{
    futures::stream::unfold(Some((upstream, closed, handle)), |state| async move {
        let (mut upstream, closed, handle) = state?;
        // Close first: a stream that is always ready must not starve it.
        tokio::select! {
            biased;
            () = closed.cancelled() => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "session closed",
                )),
                None,
            )),
            item = upstream.next() => {
                item.map(|item| (item, Some((upstream, closed, handle))))
            }
        }
    })
}

/// Copies upstream response headers onto a poem response builder.
/// Shared by the normal request path and a websocket upgrade the API server
/// refused, so both forward an upstream response the same way: without the
/// headers the shared forwarding rules drop (hop-by-hop headers, and framing
/// headers the body is re-framed without).
///
/// A `Location` to another authority is dropped. client-go follows redirects
/// and re-sends its Warpgate bearer token to the new host
fn copy_response_headers(
    mut builder: poem::ResponseBuilder,
    headers: &http::HeaderMap,
) -> poem::ResponseBuilder {
    let filter = ForwardFilter::new(headers);
    for (name, value) in headers {
        if !filter.allows(name) {
            continue;
        }
        if name == http::header::LOCATION && !is_same_authority_location(value.as_bytes()) {
            warn!(
                location = %value.to_str().map_or_else(|_| "<address withheld>".to_owned(), url_for_log),
                "Dropping cross-authority redirect from upstream Kubernetes API"
            );
            continue;
        }
        if let Ok(poem_name) = poem::http::HeaderName::from_bytes(name.as_str().as_bytes())
            && let Ok(poem_value) = poem::http::HeaderValue::from_bytes(value.as_bytes())
        {
            builder = builder.header(poem_name, poem_value);
        }
    }
    builder
}

/// Streams chunked, watch and follow responses as they arrive and buffers the
/// rest up to [`MAX_BUFFERED_RESPONSE_BYTES`]. A write's response is buffered
/// even if it is chunked, and reading it ignores `closed`, so a close can't
/// truncate a response that fits in the buffer.
async fn take_response_body(
    response: reqwest::Response,
    is_write: bool,
    query: Option<&str>,
    closed: &CancellationToken,
) -> Result<UpstreamBody, WarpgateError> {
    let is_chunked = response
        .headers()
        .get(http::header::TRANSFER_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));

    // watch: used by kubectl to await changes
    // follow: used by kubectl logs
    let is_streaming_response = query.is_some_and(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .any(|(k, v)| (k == "watch" || k == "follow") && crate::audit::parse_bool(&v))
    });

    if !is_write && (is_chunked || is_streaming_response) {
        return Ok(UpstreamBody::Streamed(
            response
                .bytes_stream()
                .map_err(reqwest::Error::without_url)
                .boxed(),
        ));
    }

    let read = buffer_response(response, MAX_BUFFERED_RESPONSE_BYTES);
    Ok(if is_write {
        read.await
    } else {
        closed
            .run_until_cancelled(read)
            .await
            .ok_or(WarpgateError::UserSessionEnded)?
    }
    .context("reading kubernetes response")?)
}

async fn _handle_normal_request_inner(
    request: AdmittedRequest<'_>,
    body: Body,
    upstream_clients: &UpstreamClientCache,
) -> Result<Response, WarpgateError> {
    let AdmittedRequest {
        req,
        api_path,
        session,
        target,
        audit_subject,
        impersonation,
        services,
        closed,
        handle,
    } = request;
    let k8s_options = target.options();
    let target_id = target.id;
    let client = upstream_clients
        .get_or_build(&target_id, k8s_options, || async {
            create_authenticated_client(k8s_options, services, false)
                .await?
                .build()
                .context("building reqwest client")
        })
        .await?;

    debug!(
        "Target Kubernetes options: cluster_url={}, auth={:?}",
        url_for_log(&k8s_options.cluster_url),
        match &k8s_options.auth {
            warpgate_common::KubernetesTargetAuth::Token(_) => "Token",
            warpgate_common::KubernetesTargetAuth::Certificate(_) => "Certificate",
            warpgate_common::KubernetesTargetAuth::IamRole(_) => "IamRole",
        }
    );

    let method = req.method().as_str();
    // Construct the full URL to the Kubernetes API server (without target prefix)
    let full_url =
        construct_target_url(req, api_path, k8s_options).context("constructing target URL")?;

    let headers = forwardable_request_headers(req.headers());

    // Bearer tokens and cookies must not be persisted to a recording or emitted
    // to a log line; this redacted view is used for both. It includes the
    // impersonation headers sent upstream.
    let mut redacted_headers: HashMap<String, String> =
        combined_header_values(&redact_headers(&headers));
    redacted_headers.extend(combined_header_values::<Vec<_>>(&impersonation));

    // Cancel slow uploads when the session closes.
    let body_bytes = closed
        .run_until_cancelled(read_body_limited_with_timeout(
            req.headers(),
            body,
            MAX_REQUEST_BODY_BYTES,
        ))
        .await
        .ok_or(WarpgateError::UserSessionEnded)??;

    // Started before the request is forwarded: when unrecorded sessions are
    // refused, a request whose recording cannot start never reaches the cluster.
    let recorder = session.api_recorder(&services.recordings).await?;
    let required = services.recordings.refuses_unrecorded_sessions();

    // Forward request to Kubernetes API
    let mut request_builder = client.request(
        http::Method::from_bytes(method.as_bytes()).context("request method")?,
        full_url.clone(),
    );

    // Host and Content-Length are set by reqwest, Authorization by the
    // client's target credential, and Accept-Encoding below.
    let mut upstream_headers = headers;
    for name in [
        http::header::HOST,
        http::header::CONTENT_LENGTH,
        http::header::CONNECTION,
        http::header::TRANSFER_ENCODING,
        http::header::AUTHORIZATION,
        http::header::ACCEPT_ENCODING,
    ] {
        upstream_headers.remove(name);
    }
    debug!(
        filtered_headers = ?redact_headers(&upstream_headers),
        "Headers being sent to upstream Kubernetes API"
    );
    request_builder = request_builder.headers(upstream_headers);
    request_builder = request_builder.headers(impersonation);
    request_builder = request_builder.header(
        http::header::ACCEPT_ENCODING,
        passthrough_accept_encoding(req.headers()),
    );

    if !body_bytes.is_empty() {
        request_builder = request_builder.body(body_bytes.clone());
    }

    // Debug logging for upstream request
    debug!(
        method = method,
        url = %url_for_log(full_url.as_str()),
        headers = ?redacted_headers,
        body_size = body_bytes.len(),
        "Sending request to upstream Kubernetes API"
    );

    let is_write = !req.method().is_safe();
    let record = ApiRequestRecord {
        method,
        url: full_url.as_ref(),
        headers: &redacted_headers,
        body: &body_bytes,
    };
    let (unanswered, sent) = record_then_send(
        session.api_recording(),
        recorder,
        required,
        &record,
        async {
            // A write that reached the cluster runs to completion across a
            // close, so the client learns whether it was applied and an audited
            // one keeps its event. A close before dispatch still refuses it.
            if is_write && closed.is_cancelled() {
                return Err(WarpgateError::UserSessionEnded);
            }

            // A kubelet `/run` must be audited once it is sent, even if no
            // answer arrives, so the guard is created before the send.
            let pending_run = classify_node_run(method, api_path, req.uri().query())
                .map(|run| PendingRun::new(run, audit_subject));

            let sent = if is_write {
                request_builder.send().await
            } else {
                closed
                    .run_until_cancelled(request_builder.send())
                    .await
                    .ok_or(WarpgateError::UserSessionEnded)?
            };
            Ok((pending_run, sent))
        },
    )
    .await?;
    let (pending_run, sent) = sent?;

    // Audit before a response read error aborts this task.
    if let Some(write) = classify_pod_write(method, api_path, req.uri().query()) {
        let content_type = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let status = sent.as_ref().ok().map(|r| r.status().as_u16());
        for event in write
            .read(content_type, &body_bytes)
            .audit_events(audit_subject, status)
        {
            event.emit();
        }
    }

    let response = sent?;
    let status = response.status();
    let response_headers = response.headers().clone();

    if let Some(run) = pending_run {
        run.answered(status.as_u16());
    }

    // The cached client's credential may have been rotated or expired upstream;
    // build a fresh one for the next request.
    if status == http::StatusCode::UNAUTHORIZED {
        upstream_clients.remove(&target_id);
    }

    debug!(
        method = method,
        url = %url_for_log(full_url.as_str()),
        status = %status,
        response_headers = ?response_headers,
        "Received response from upstream Kubernetes API"
    );

    // A streamed body is recorded as empty.
    let (response_body, body_for_recording) =
        match take_response_body(response, is_write, req.uri().query(), &closed).await? {
            UpstreamBody::Buffered(bytes) => (Body::from_bytes(bytes.clone()), bytes),
            UpstreamBody::Streamed(upstream) => (
                Body::from_bytes_stream(end_on_close(
                    upstream.map_err(std::io::Error::other),
                    closed,
                    handle,
                )),
                bytes::Bytes::new(),
            ),
        };

    if let Some(unanswered) = unanswered {
        let body_for_recording = decode_response_body_for_recording(
            response_headers.get(http::header::CONTENT_ENCODING),
            &body_for_recording,
            MAX_BUFFERED_RESPONSE_BYTES,
        );
        record_answer(
            session.api_recording(),
            unanswered,
            required,
            &record,
            status.as_u16(),
            &body_for_recording,
        )
        .await;
    }

    let poem_response =
        copy_response_headers(Response::builder().status(status), &response_headers);

    Ok(poem_response.body(response_body))
}

/// What an API request's record says of the request itself.
struct ApiRequestRecord<'a> {
    method: &'a str,
    url: &'a str,
    /// Already redacted (see [`redact_headers`]).
    headers: &'a HashMap<String, String>,
    body: &'a [u8],
}

/// Writes an API request's record, then sends the request: `send` is not polled
/// until the record has been written and, with `required` (unrecorded sessions
/// are refused), flushed. When required, a record that cannot be written refuses
/// the request with [`WarpgateError::SessionRecordingFailed`], so `send` never
/// runs, and every later request of the session is refused too (see
/// [`SessionApiRecording::record`]). Otherwise a failed write is logged and
/// counted once and the request goes on. Without a recording, `send` runs at once.
///
/// The recorded request is returned as unanswered, for [`record_answer`]. Dropped
/// before that, also while `send` runs, it is listed without a status.
async fn record_then_send<T>(
    api: &SessionApiRecording,
    recorder: Option<Arc<KubernetesRecorder>>,
    required: bool,
    record: &ApiRequestRecord<'_>,
    send: impl Future<Output = T>,
) -> Result<(Option<UnansweredRequest>, T), WarpgateError> {
    let mut unanswered = recorder.map(|recorder| UnansweredRequest {
        recorder,
        entry: None,
    });
    if let Some(unanswered) = &mut unanswered {
        let recorder = unanswered.recorder.clone();
        api.record(recorder, required, async |recorder| {
            let entry = recorder
                .record_request(
                    record.method,
                    record.url,
                    record.headers.clone(),
                    record.body,
                )
                .await?;
            unanswered.entry = Some(entry);
            Ok(())
        })
        .await?;
    }
    let sent = send.await;
    Ok((unanswered, sent))
}

/// Writes the record of an API request with its response. The request then no
/// longer counts as unanswered. A failure is logged and counted by
/// [`SessionApiRecording::record`], and refuses the session's later requests when
/// required; the response still goes out.
async fn record_answer(
    api: &SessionApiRecording,
    mut unanswered: UnansweredRequest,
    required: bool,
    record: &ApiRequestRecord<'_>,
    status: u16,
    body: &[u8],
) {
    let recorder = unanswered.recorder.clone();
    let _response_recorded = api
        .record(recorder, required, async |recorder| {
            recorder
                .record_response(
                    record.method,
                    record.url,
                    record.headers.clone(),
                    record.body,
                    status,
                    body,
                )
                .await?;
            // Before the flush: dropped during it, the request is listed already
            unanswered.entry = None;
            Ok(())
        })
        .await;
}

/// The program's input, from the client. Channels 1 to 3 (output, error output,
/// how the command ended) are from the cluster.
const STDIN_CHANNEL: u8 = 0;

/// The last channel of an exec / attach stream: terminal sizes, from the client.
const RESIZE_CHANNEL: u8 = 4;

/// On `v5.channel.k8s.io` not a channel: it is followed by the one channel
/// whose input the client has finished.
const CLOSE_SIGNAL: u8 = 255;

/// What is sent on [`RESIZE_CHANNEL`]. The cluster ignores the case of the names.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalSize {
    #[serde(rename = "Width", alias = "width")]
    width: u32,
    #[serde(rename = "Height", alias = "height")]
    height: u32,
}

/// How many frames of an exec / attach stream may wait for its recorder, and how
/// many bytes of them.
const FRAME_QUEUE_CAPACITY: usize = 1000;
const FRAME_QUEUE_BYTES: u32 = 16 * 1024 * 1024;

/// A frame, and the room it takes in its queue until it is dropped.
type QueuedFrame = (Vec<u8>, OwnedSemaphorePermit);

/// The sending end of the queue in front of a stream's recorder, which is full by
/// frames or by bytes.
#[derive(Clone)]
struct FrameQueue {
    sender: mpsc::Sender<QueuedFrame>,
    /// What is left of [`FRAME_QUEUE_BYTES`].
    room: Arc<Semaphore>,
}

impl FrameQueue {
    fn new() -> (Self, mpsc::Receiver<QueuedFrame>) {
        let (sender, receiver) = mpsc::channel(FRAME_QUEUE_CAPACITY);
        let room = Arc::new(Semaphore::new(FRAME_QUEUE_BYTES as usize));
        (Self { sender, room }, receiver)
    }

    /// Waits while the queue is full. A frame larger than all of it waits until it
    /// is the only one. `false` once the recorder has stopped.
    async fn push(&self, frame: Vec<u8>) -> bool {
        let size = u32::try_from(frame.len())
            .unwrap_or(u32::MAX)
            .min(FRAME_QUEUE_BYTES);
        let Ok(room) = self.room.clone().acquire_many_owned(size).await else {
            return false;
        };
        self.sender.send((frame, room)).await.is_ok()
    }
}

/// Records an exec / attach stream. On a failed write the recording is reported
/// once and stops; when unrecorded sessions are refused, `recording_failed` is
/// cancelled, which ends the stream. The screen that its snapshots are made of is
/// counted in `room`; without room the recording goes on, and has no snapshots.
/// A stream without a `terminal` has no screen.
async fn run_websocket_recording(
    recorder: TerminalRecorder,
    terminal: Option<(u32, u32)>,
    room: Box<dyn ScreenRoom>,
    mut rx: mpsc::Receiver<QueuedFrame>,
    recording_failed: CancellationToken,
) {
    recorder.count_screen(terminal, room).await;
    while let Some((data, _room)) = rx.recv().await {
        if data.is_empty() {
            continue;
        }
        #[allow(clippy::indexing_slicing, reason = "length checked")]
        let msg_type = data[0];
        #[allow(clippy::indexing_slicing, reason = "length checked")]
        let data = data[1..].to_vec();

        let result = match msg_type {
            // stdin, stdout, stderr, and the cluster's own channel for how the
            // command ended, which is kept with stderr
            0..=3 => {
                recorder
                    .write(
                        TerminalRecordingStreamId::from_usual_fd_number(msg_type)
                            .unwrap_or(TerminalRecordingStreamId::Error),
                        &data,
                    )
                    .await
            }
            RESIZE_CHANNEL => {
                if let Ok(size) = serde_json::from_slice::<TerminalSize>(&data) {
                    recorder.write_pty_resize(size.width, size.height).await
                } else {
                    continue;
                }
            }
            _ => continue,
        };
        if let Err(e) = result {
            if recorder.write_failed(&e) {
                recording_failed.cancel();
            }
            return;
        }
    }
}

/// Start an exec or attach stream's recording, before the stream opens. `Ok(None)`
/// when recording is disabled. A failure to start is logged (by `start_for`); it is
/// then [`WarpgateError::SessionNotRecorded`] when unrecorded sessions are refused,
/// and `Ok(None)` otherwise (the default). When they are refused, the recording's
/// first write is waited for, so a file that cannot be written (a full disk)
/// refuses the stream before it opens; that failure is logged and counted once.
async fn start_stream_recording(
    owner: &RecordingOwner,
    target_session_id: &TargetSessionId,
    recordings: &SessionRecordings,
    metadata: SessionRecordingMetadata,
) -> Result<Option<TerminalRecorder>, WarpgateError> {
    checked_stream_recording(
        recordings,
        recordings
            .start_for::<TerminalRecorder, _>(owner, target_session_id, metadata)
            .await,
    )
    .await
}

/// What [`start_stream_recording`] makes of a started recording: when unrecorded
/// sessions are refused, its first write is waited for.
async fn checked_stream_recording<E>(
    recordings: &SessionRecordings,
    started: Result<Option<TerminalRecorder>, E>,
) -> Result<Option<TerminalRecorder>, WarpgateError> {
    let required = recordings.refuses_unrecorded_sessions();
    match started {
        Ok(Some(recorder)) if required => match recorder.write_header().await {
            Ok(()) => Ok(Some(recorder)),
            Err(error) => {
                recorder.write_failed(&error);
                Err(WarpgateError::SessionNotRecorded)
            }
        },
        Ok(recorder) => Ok(recorder),
        Err(_) if required => Err(WarpgateError::SessionNotRecorded),
        Err(_) => Ok(None),
    }
}

/// The subprotocols whose frames [`stream_frame`] can read for the recording: a
/// channel byte then that channel's data, or in the base64 ones a digit then the
/// encoded data, in a text or a binary frame.
const RECORDABLE_SUBPROTOCOLS: [&str; 7] = [
    "channel.k8s.io",
    "v2.channel.k8s.io",
    "v3.channel.k8s.io",
    "v4.channel.k8s.io",
    "v5.channel.k8s.io",
    "base64.channel.k8s.io",
    "v4.base64.channel.k8s.io",
];

/// Whether a stream on the subprotocol the cluster agreed to can be recorded. A
/// stream with no agreed subprotocol is not known to be recordable.
fn is_recordable_subprotocol(negotiated: Option<&str>) -> bool {
    negotiated.is_some_and(|protocol| RECORDABLE_SUBPROTOCOLS.contains(&protocol))
}

/// The subprotocols the cluster is asked to choose from: those the client offers,
/// and with `recording_required` only the ones that can be recorded, so the
/// cluster cannot agree to a stream the recording cannot hold.
fn cluster_subprotocols(offered: Vec<String>, recording_required: bool) -> Vec<String> {
    offered
        .into_iter()
        .filter(|protocol| {
            !recording_required || RECORDABLE_SUBPROTOCOLS.contains(&protocol.as_str())
        })
        .collect()
}

/// How a stream is opened, as far as its recording decides.
struct StreamRecording {
    /// The subprotocols to offer the cluster (see [`cluster_subprotocols`]).
    protocols: Vec<String>,
    /// `None` for a stream that is not recorded.
    recorder: Option<TerminalRecorder>,
    /// The stream has a recording and may not go on without it.
    required: bool,
}

/// Decides how a stream is opened, and starts its recording. Every refusal that
/// depends on the request alone comes before the recording starts, so a refused
/// stream leaves no recording of a command that never reached the cluster. With
/// recording on and unrecorded sessions refused:
/// - a stream that has no recording (anything but exec and attach) is refused,
///   all but port-forward, which is never recorded;
/// - an exec or attach stream is offered to the cluster on recordable
///   subprotocols only, and refused when the client offers none of them, or no
///   `Sec-WebSocket-Protocol` header at all.
///
/// Each refusal is [`WarpgateError::SessionNotRecorded`]; so is a recording that
/// cannot start (see [`start_stream_recording`]).
async fn prepare_stream_recording(
    operation: Option<&StreamOperation>,
    headers: &http::HeaderMap,
    owner: &RecordingOwner,
    target_session_id: &TargetSessionId,
    recordings: &SessionRecordings,
) -> Result<StreamRecording, WarpgateError> {
    let metadata = operation.and_then(StreamOperation::recording_metadata);
    let refuses_unrecorded = recordings.refuses_unrecorded_sessions();
    // An unreadable setting counts as on, so a refusal that depends on it fails
    // closed.
    let recordings_on = refuses_unrecorded
        && recordings
            .enabled()
            .await
            .inspect_err(|error| warn!("Failed to read the recording settings: {error}"))
            .unwrap_or(true);

    if recordings_on
        && metadata.is_none()
        && !operation.is_some_and(StreamOperation::is_port_forward)
    {
        warn!("Refusing a Kubernetes stream that has no recording");
        return Err(WarpgateError::SessionNotRecorded);
    }

    let must_record = recordings_on && metadata.is_some();
    let protocols = cluster_subprotocols(requested_websocket_protocols(headers), must_record);
    if must_record && protocols.is_empty() {
        warn!(
            "Refusing a Kubernetes stream: the client offers no subprotocol that can be recorded"
        );
        return Err(WarpgateError::SessionNotRecorded);
    }

    let recorder = match metadata {
        Some(metadata) => {
            start_stream_recording(owner, target_session_id, recordings, metadata).await?
        }
        None => None,
    };
    Ok(StreamRecording {
        protocols,
        required: refuses_unrecorded && recorder.is_some(),
        recorder,
    })
}

/// Who sends a frame of an exec / attach stream.
#[derive(Clone, Copy)]
enum FrameSender {
    Client,
    Cluster,
}

impl FrameSender {
    const fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Cluster => "cluster",
        }
    }
}

/// Counts one more frame. Returns the count for the 1st, 2nd, 4th, 8th and so on
/// only, so that a flood of frames does not become one of log lines.
fn count_to_log(counter: &AtomicU64) -> Option<u64> {
    let count = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    count.is_power_of_two().then_some(count)
}

/// The final count, unless [`count_to_log`] returned it last.
fn total_to_log(counter: &mut AtomicU64) -> Option<u64> {
    let count = *counter.get_mut();
    (count > 0 && !count.is_power_of_two()).then_some(count)
}

/// Hands the frames one side of an exec / attach stream sends to its recorder,
/// each before it is passed on.
struct FrameRecorder {
    sender: FrameSender,
    /// `None` for a stream that is not recorded.
    recorder_tx: Option<FrameQueue>,
    recording_failed: CancellationToken,
    /// The stream may not go on without its recording.
    required: bool,
    framing: ChannelFraming,
    /// Frames passed on that the recording does not hold.
    unrecorded: AtomicU64,
    /// The client's frames on output channels, recorded as its input.
    client_output: AtomicU64,
}

impl FrameRecorder {
    /// A frame that cannot be recorded faithfully ([`StreamFrame::Unrecordable`],
    /// [`StreamFrame::ClientOutput`]) is an error when the recording is required,
    /// which ends the stream before the frame is passed on. Otherwise it is logged
    /// and passes, the first kind unrecorded. So does, without a line of its own, a
    /// frame whose recorder has stopped.
    async fn record(&self, msg: &tungstenite::Message) -> anyhow::Result<()> {
        if self.recording_failed.is_cancelled() {
            return Err(WarpgateError::SessionRecordingFailed.into());
        }
        // Port-forward ends here: its channels mean something else.
        let Some(recorder_tx) = &self.recorder_tx else {
            return Ok(());
        };
        let frame = match stream_frame(msg, self.framing).sent_by(self.sender) {
            StreamFrame::Data(frame) => frame,
            StreamFrame::NoData => return Ok(()),
            StreamFrame::ClientOutput(_) if self.required => {
                bail!(
                    "Closing the Kubernetes stream: a frame cannot be recorded (the client sent it on an output channel)"
                );
            }
            StreamFrame::ClientOutput(frame) => {
                if let Some(count) = count_to_log(&self.client_output) {
                    warn!(
                        count,
                        "A frame the client sent on an output channel of a Kubernetes stream is recorded as its input"
                    );
                }
                frame
            }
            StreamFrame::Unrecordable(reason) if self.required => {
                bail!("Closing the Kubernetes stream: a frame cannot be recorded ({reason})");
            }
            StreamFrame::Unrecordable(reason) => {
                if let Some(count) = count_to_log(&self.unrecorded) {
                    warn!(
                        sender = self.sender.name(),
                        reason, count, "A frame of a Kubernetes stream is not in its recording"
                    );
                }
                return Ok(());
            }
        };
        if !recorder_tx.push(frame).await && self.required {
            return Err(WarpgateError::SessionRecordingFailed.into());
        }
        Ok(())
    }
}

impl Drop for FrameRecorder {
    fn drop(&mut self) {
        if let Some(count) = total_to_log(&mut self.unrecorded) {
            warn!(
                sender = self.sender.name(),
                count, "Frames of a Kubernetes stream that ended are not in its recording"
            );
        }
        if let Some(count) = total_to_log(&mut self.client_output) {
            warn!(
                count,
                "Frames the client sent on output channels of a Kubernetes stream that ended are recorded as its input"
            );
        }
    }
}

/// Passes an upgraded stream between the user and the cluster, and records it,
/// until it ends or `closed` or `recording_failed` ends it.
async fn relay_stream<U, UM, UE, C, CM, CE>(
    user: U,
    cluster: C,
    recorder_tx: Option<FrameQueue>,
    recording_failed: CancellationToken,
    closed: CancellationToken,
    required: bool,
    framing: ChannelFraming,
) -> anyhow::Result<()>
where
    U: Stream<Item = Result<UM, UE>> + Sink<UM>,
    UM: TungsteniteCompatibleWebsocketMessage,
    C: Stream<Item = Result<CM, CE>> + Sink<CM>,
    CM: TungsteniteCompatibleWebsocketMessage,
    anyhow::Error:
        From<UE> + From<<U as Sink<UM>>::Error> + From<CE> + From<<C as Sink<CM>>::Error>,
{
    let frame_recorder = |sender| {
        Arc::new(FrameRecorder {
            sender,
            recorder_tx: recorder_tx.clone(),
            recording_failed: recording_failed.clone(),
            required,
            framing,
            unrecorded: AtomicU64::new(0),
            client_output: AtomicU64::new(0),
        })
    };

    // From the user to the cluster.
    let from_user = frame_recorder(FrameSender::Client);
    let from_cluster = frame_recorder(FrameSender::Cluster);
    let (server_to_client, client_to_server) = pump_websockets(
        user.split(),
        cluster.split(),
        move |msg| {
            let frames = from_user.clone();
            async move {
                tracing::debug!("Server: {}, {} bytes", variant_name(&msg), msg.len());
                frames.record(&msg).await?;
                anyhow::Ok(msg)
            }
        },
        move |msg| {
            let frames = from_cluster.clone();
            async move {
                tracing::debug!("Client: {}, {} bytes", variant_name(&msg), msg.len());
                frames.record(&msg).await?;
                anyhow::Ok(msg)
            }
        },
    );

    // Whichever direction ends first takes the stream down; the pumps see to
    // it that this is not before the user has what the cluster sent. A
    // session close (admin close, or a user's deletion) takes the stream
    // down the same way, so a long-lived `exec`/`attach`/`port-forward`
    // cannot outlive the access that opened it.
    let result = tokio::select! {
        biased;
        () = closed.cancelled() => Ok(()),
        () = recording_failed.cancelled() => {
            warn!("Closing the Kubernetes stream: its recording failed");
            Ok(())
        }
        result = server_to_client => result,
        result = client_to_server => result,
    };
    match result {
        Err(error) if is_peer_gone(&error) => debug!("Websocket peer gone: {error:#}"),
        result => result?,
    }
    debug!("Closing Websocket stream");
    Ok::<(), anyhow::Error>(())
}

async fn _handle_websocket_request_inner(
    request: AdmittedRequest<'_>,
    ws: WebSocket,
) -> anyhow::Result<impl IntoResponse> {
    let AdmittedRequest {
        req,
        api_path,
        session,
        target,
        audit_subject,
        impersonation,
        services,
        closed,
        handle,
    } = request;
    let k8s_options = target.options();
    let full_url = construct_target_url(req, api_path, k8s_options)?;

    let client = create_authenticated_client(k8s_options, services, true)
        .await?
        .build()?;

    // Classified independently of recording: an audit trail must not depend on
    // whether session recording happens to be switched on.
    let operation = classify_stream(api_path, req.uri().query());

    let StreamRecording {
        protocols: ws_protocols,
        recorder,
        required: recording_required,
    } = prepare_stream_recording(
        operation.as_ref(),
        req.headers(),
        &session.recording_owner(),
        &session.id(),
        &services.recordings,
    )
    .await?;

    // Cancelled when the recording fails and unrecorded sessions are refused: the
    // stream then ends like a session close.
    let recording_failed = closed.child_token();
    let recorder_tx = recorder.map(|recorder| {
        let (recorder_tx, recorder_rx) = FrameQueue::new();
        let terminal = operation.as_ref().and_then(StreamOperation::terminal_size);
        // Under the request's span: the log is kept by session.
        let recording = run_websocket_recording(
            recorder,
            terminal,
            session.screen_room(),
            recorder_rx,
            recording_failed.clone(),
        );
        tokio::spawn(recording.in_current_span());
        recorder_tx
    });

    let upstream_request = client.get(full_url).headers(impersonation);

    // Poem commits downstream protocol headers at on_upgrade, so negotiate
    // upstream first. Audit 101 before validation: the cluster's stream has
    // already started even if its handshake is invalid.
    let connection = tokio::select! {
        biased;
        () = closed.cancelled() => bail!("Session closed while upgrading the Kubernetes websocket"),
        result = connect_upstream_websocket(upstream_request, &ws_protocols, || {
            if let Some(operation) = &operation {
                operation.audit_event(audit_subject).emit();
            }
        }) => result,
    };
    let (client_socket, selected_protocol) = match connection {
        Ok(UpstreamWebsocket::Established { socket, protocol }) => (socket, protocol),
        // Audit, then forward the cluster's refusal.
        Ok(UpstreamWebsocket::Rejected(response)) => {
            if let Some(operation) = &operation {
                operation
                    .rejection_event(audit_subject, response.status().as_u16())
                    .emit();
            }
            let mut response = forward_rejected_upstream_response(response);
            let body = Box::pin(response.take_body().into_bytes_stream());
            response.set_body(Body::from_bytes_stream(end_on_close(body, closed, handle)));
            return Ok(response);
        }
        // Transport or invalid-handshake failures have no response to forward.
        Err(error) => {
            error!("Websocket handling error: {error:#}");
            return Ok(poem::Error::from_string(
                "Kubernetes API websocket connection failed",
                http::StatusCode::BAD_GATEWAY,
            )
            .into_response());
        }
    };

    // The cluster was offered recordable subprotocols only, and the library
    // refuses an answer that names one not offered, so this holds; it is
    // checked all the same, before the client's side is upgraded.
    if recording_required && !is_recordable_subprotocol(selected_protocol.as_deref()) {
        warn!("Closing the Kubernetes stream: its subprotocol cannot be recorded");
        return Err(WarpgateError::SessionNotRecorded.into());
    }

    let framing = ChannelFraming::of_subprotocol(selected_protocol.as_deref());

    // Poem requires a Sync callback; the socket is Send and consumed once.
    let client_socket = std::sync::Mutex::new(client_socket);

    let ws_handler_inner = move |socket: WebSocketStream| async move {
        let client_socket = client_socket
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _session_handle = handle;
        relay_stream(
            socket,
            *client_socket,
            recorder_tx,
            recording_failed,
            closed,
            recording_required,
            framing,
        )
        .await
    };

    // poem drives the upgraded stream after this handler has returned, so the
    // request span is carried over explicitly; the database log layer keeps
    // only events that fall under a session span.
    let span = tracing::Span::current();

    let ws = ws.config(served_websocket_config(None));

    // Echo the API server's selection, which the library checked was offered.
    let ws = match selected_protocol {
        Some(protocol) => ws.protocols(vec![protocol]),
        None => ws,
    };

    Ok(ws
        .on_upgrade(move |socket| {
            async move {
                if let Err(error) = ws_handler_inner(socket).await {
                    error!("Websocket handling error: {error:?}");
                }
            }
            .instrument(span)
        })
        .into_response())
}

/// Kubernetes can send an empty protocol header when the client offered none.
/// Adapt only that response; reqwest-websocket still owns handshake validation.
struct KubernetesWebsocketRequest(reqwest::RequestBuilder);

impl reqwest_websocket::RequestBuilder for KubernetesWebsocketRequest {
    type Client = KubernetesWebsocketClient;

    fn build_split(
        self,
    ) -> (
        Self::Client,
        Result<reqwest::Request, reqwest_websocket::Error>,
    ) {
        let (client, request) = self.0.build_split();
        (
            KubernetesWebsocketClient(client),
            request.map_err(Into::into),
        )
    }
}

struct KubernetesWebsocketClient(reqwest::Client);

impl reqwest_websocket::Client for KubernetesWebsocketClient {
    async fn execute(
        &self,
        request: reqwest::Request,
    ) -> Result<reqwest::Response, reqwest_websocket::Error> {
        let offered_protocol = request
            .headers()
            .contains_key(http::header::SEC_WEBSOCKET_PROTOCOL);
        let mut response = self.0.execute(request).await?;
        if !offered_protocol && response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            let mut protocols = response
                .headers()
                .get_all(http::header::SEC_WEBSOCKET_PROTOCOL)
                .iter();
            let single_empty = protocols
                .next()
                .is_some_and(|value| value.as_bytes().is_empty())
                && protocols.next().is_none();
            if single_empty {
                response
                    .headers_mut()
                    .remove(http::header::SEC_WEBSOCKET_PROTOCOL);
            }
        }
        Ok(response)
    }
}

enum UpstreamWebsocket {
    // Box the socket to keep the enum small.
    Established {
        socket: Box<reqwest_websocket::WebSocket>,
        protocol: Option<String>,
    },
    Rejected(reqwest::Response),
}

/// Logged by its status alone: the cluster's body and headers can hold any text.
fn forward_rejected_upstream_response(response: reqwest::Response) -> Response {
    let status = response.status();
    error!(
        "Websocket handling error: Unexpected websocket response status from Kubernetes API: {status}"
    );
    let headers = response.headers().clone();
    let body = response
        .bytes_stream()
        .map_err(|error| std::io::Error::other(error.without_url()));

    copy_response_headers(Response::builder().status(status), &headers)
        .body(Body::from_bytes_stream(body))
}

/// The default of a method's argument, whose type is of a version of the
/// WebSocket library that `reqwest_websocket` does not hand on.
fn default_argument<T, A: Default, R>(_method: fn(T, A) -> R) -> A {
    A::default()
}

/// Connect before replying downstream so both sides use the selected protocol.
/// Audit a 101 before validation: the cluster has already started the stream.
async fn connect_upstream_websocket(
    request: reqwest::RequestBuilder,
    protocols: &[String],
    on_switching_protocols: impl FnOnce(),
) -> anyhow::Result<UpstreamWebsocket> {
    let config = default_argument(Upgraded::<KubernetesWebsocketRequest>::web_socket_config)
        .max_write_buffer_size(websocket_write_buffer_limit(None));
    let response = KubernetesWebsocketRequest(request)
        .upgrade()
        .protocols(protocols.to_vec())
        .web_socket_config(config)
        .send()
        .await
        .map_err(websocket_error_without_url)
        .context("sending websocket request to Kubernetes API")?;
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Ok(UpstreamWebsocket::Rejected(response.into_inner()));
    }
    on_switching_protocols();
    let socket = response
        .into_websocket()
        .await
        .map_err(websocket_error_without_url)
        .context("negotiating websocket connection with Kubernetes")?;
    let protocol = socket.protocol().map(ToOwned::to_owned);
    Ok(UpstreamWebsocket::Established {
        socket: Box::new(socket),
        protocol,
    })
}

/// A WebSocket error from the cluster, without the URL a reqwest error inside
/// it would carry into the log: its query can hold a caller's values (an exec
/// command, for one).
fn websocket_error_without_url(error: reqwest_websocket::Error) -> reqwest_websocket::Error {
    match error {
        reqwest_websocket::Error::Reqwest(error) => {
            reqwest_websocket::Error::Reqwest(error.without_url())
        }
        error => error,
    }
}

/// How the frames of a stream name their channel.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChannelFraming {
    /// A channel byte, then the data.
    Binary,
    /// The same, with [`CLOSE_SIGNAL`].
    BinaryV5,
    /// A digit, then the data in base64.
    Base64,
}

impl ChannelFraming {
    fn of_subprotocol(negotiated: Option<&str>) -> Self {
        match negotiated {
            Some("v5.channel.k8s.io") => Self::BinaryV5,
            Some(protocol) if protocol.ends_with("base64.channel.k8s.io") => Self::Base64,
            _ => Self::Binary,
        }
    }
}

/// What a frame is to the recording.
#[derive(Debug, PartialEq, Eq)]
enum StreamFrame {
    /// A channel byte, then that channel's data, decoded.
    Data(Vec<u8>),
    /// Nothing to record: a ping, pong, close or empty frame, or the end of a
    /// channel's input.
    NoData,
    /// What the client sent on one of the cluster's channels, as a frame on
    /// [`STDIN_CHANNEL`]: the recording has no stream of its own for it, and it is
    /// not output of the target.
    ClientOutput(Vec<u8>),
    /// Why the recording cannot hold it. Never anything the frame holds.
    Unrecordable(&'static str),
}

impl StreamFrame {
    /// Tells apart data on a channel that belongs to the other side, which must
    /// not be recorded as that side's. An empty frame there holds nothing.
    fn sent_by(self, sender: FrameSender) -> Self {
        let mut frame = match self {
            Self::Data(frame) => frame,
            other => return other,
        };
        let Some((channel, data)) = frame.split_first_mut() else {
            return Self::NoData;
        };
        let clients_channel = matches!(*channel, STDIN_CHANNEL | RESIZE_CHANNEL);
        if clients_channel == matches!(sender, FrameSender::Client) {
            return Self::Data(frame);
        }
        if data.is_empty() {
            return Self::NoData;
        }
        match sender {
            FrameSender::Client => {
                *channel = STDIN_CHANNEL;
                Self::ClientOutput(frame)
            }
            FrameSender::Cluster => {
                Self::Unrecordable("the cluster sent it on a channel of the client")
            }
        }
    }
}

/// Decodes what the cluster decodes: its decoder (Go's `base64.StdEncoding`)
/// also skips line breaks, wherever they are, which [`stream_frame`] removes,
/// and ignores the bits left over at the end.
static CLUSTER_BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// Reads a frame the way the cluster does, so that whatever reaches a program as
/// input is known here. The cluster does not look at whether a frame is a text or
/// a binary one, on any subprotocol, and skips an empty one.
fn stream_frame(msg: &tungstenite::Message, framing: ChannelFraming) -> StreamFrame {
    let data: &[u8] = match msg {
        tungstenite::Message::Binary(data) => data,
        tungstenite::Message::Text(text) => text.as_bytes(),
        _ => return StreamFrame::NoData,
    };
    let Some((&channel, payload)) = data.split_first() else {
        return StreamFrame::NoData;
    };
    if framing == ChannelFraming::BinaryV5 && channel == CLOSE_SIGNAL {
        return match payload {
            [0..=RESIZE_CHANNEL] => StreamFrame::NoData,
            _ => StreamFrame::Unrecordable("a close signal that names no single channel"),
        };
    }
    let base64_framing = framing == ChannelFraming::Base64;
    let channel = if base64_framing {
        channel.wrapping_sub(b'0')
    } else {
        channel
    };
    if channel > RESIZE_CHANNEL {
        return StreamFrame::Unrecordable("unknown channel");
    }

    let mut frame = vec![channel];
    if base64_framing {
        let encoded: Vec<u8> = payload
            .iter()
            .copied()
            .filter(|byte| !matches!(byte, b'\r' | b'\n'))
            .collect();
        let Ok(decoded) = CLUSTER_BASE64.decode(encoded) else {
            return StreamFrame::Unrecordable("not base64");
        };
        frame.extend(decoded);
    } else {
        frame.extend_from_slice(payload);
    }

    if let [RESIZE_CHANNEL, size @ ..] = frame.as_slice()
        && !size.is_empty()
        && serde_json::from_slice::<TerminalSize>(size).is_err()
    {
        return StreamFrame::Unrecordable("unreadable terminal size");
    }
    StreamFrame::Data(frame)
}

/// Match Poem's downstream parsing: only the first header, split on commas.
/// Clients such as kubeterm may offer no subprotocol.
fn requested_websocket_protocols(headers: &http::HeaderMap) -> Vec<String> {
    headers
        .get(http::header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        .map_or_default(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|protocol| !protocol.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
}

#[cfg(test)]
mod websocket_error_tests {
    use super::websocket_error_without_url;

    /// A failed WebSocket request to the cluster is logged as `{error:?}` of
    /// an `anyhow` chain; no link of it names the URL, whose query carries
    /// the exec command.
    #[tokio::test]
    async fn a_websocket_error_is_logged_without_its_url() {
        const SENTINEL: &str = "cmd-sentinel-41fa";
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let error = warpgate_tls::http_client_builder(
            false,
            warpgate_tls::TlsCryptoLevel::Normal,
            warpgate_tls::UnencryptedHttp::Allow,
        )
        .unwrap()
        .build()
        .unwrap()
        .get(format!("http://127.0.0.1:{port}/exec?command={SENTINEL}"))
        .send()
        .await
        .unwrap_err();
        // The fixture carries the value, or the test would prove nothing.
        assert!(format!("{error:?}").contains(SENTINEL));
        let error = websocket_error_without_url(reqwest_websocket::Error::from(error));
        let logged = format!(
            "{:?}",
            anyhow::Error::from(error).context("sending websocket request")
        );
        assert!(logged.contains("reqwest error"), "{logged}");
        assert!(!logged.contains(SENTINEL), "{logged}");
    }
}

#[cfg(test)]
mod tests {
    /// Read the full request head before replying so unread bytes cannot reset
    /// the mock connection when the server task exits.
    async fn drain_request_head(stream: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0, "peer closed before sending a full request head");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
    }

    #[tokio::test]
    async fn watchlist_gzip_members_reach_the_client_whole() {
        use std::io::Read;

        use futures::TryStreamExt;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio_util::sync::CancellationToken;
        use warpgate_common_http::UpstreamBody;

        use super::take_response_body;
        use crate::recording::tests::gzip_member;
        use crate::server::auth::upstream_client_builder;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut events: String = (0..4)
            .map(|i| {
                format!(r#"{{"type":"ADDED","object":{{"metadata":{{"name":"svc-{i}"}}}}}}"#) + "\n"
            })
            .collect();
        events.push_str(
            r#"{"type":"BOOKMARK","object":{"metadata":{"annotations":{"k8s.io/initial-events-end":"true"}}}}"#,
        );
        events.push('\n');

        // One gzip member per event, each in its own chunk.
        let members: Vec<Vec<u8>> = events
            .split_inclusive('\n')
            .map(|line| gzip_member(line.as_bytes()))
            .collect();
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for member in &members {
            wire.extend_from_slice(format!("{:x}\r\n", member.len()).as_bytes());
            wire.extend_from_slice(member);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drain_request_head(&mut stream).await;
            stream.write_all(&wire).await.unwrap();
            stream.flush().await.unwrap();
        });

        let client = upstream_client_builder(&format!("http://{address}"))
            .build()
            .unwrap();
        let query = "watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
        let response = client
            .get(format!("http://{address}/api/v1/services?{query}"))
            .header(reqwest::header::ACCEPT_ENCODING, "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_ENCODING)
                .unwrap(),
            "gzip"
        );

        let taken = take_response_body(response, false, Some(query), &CancellationToken::new())
            .await
            .unwrap();
        let UpstreamBody::Streamed(stream) = taken else {
            panic!("a watch response must be streamed");
        };
        let received = stream
            .try_collect::<Vec<bytes::Bytes>>()
            .await
            .unwrap()
            .concat();
        assert_eq!(received, members.concat());

        let mut decoded = String::new();
        flate2::read::MultiGzDecoder::new(received.as_slice())
            .read_to_string(&mut decoded)
            .unwrap();
        assert_eq!(decoded, events);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn gzipped_list_is_buffered_as_received() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio_util::sync::CancellationToken;
        use warpgate_common_http::UpstreamBody;

        use super::take_response_body;
        use crate::server::auth::upstream_client_builder;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let gz = crate::recording::tests::gzip_member(br#"{"kind":"ServiceList","items":[]}"#);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let reply = gz.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drain_request_head(&mut stream).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                reply.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&reply).await.unwrap();
            stream.flush().await.unwrap();
        });

        let client = upstream_client_builder(&format!("http://{address}"))
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{address}/api/v1/services"))
            .header(reqwest::header::ACCEPT_ENCODING, "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .unwrap(),
            gz.len().to_string().as_str()
        );

        let taken = take_response_body(response, false, None, &CancellationToken::new())
            .await
            .unwrap();
        let UpstreamBody::Buffered(raw) = taken else {
            panic!("a small list must be buffered");
        };
        assert_eq!(raw.as_ref(), gz.as_slice());
        server.await.unwrap();
    }

    #[test]
    fn websocket_protocols_are_optional_and_read_from_the_first_header_only() {
        use super::requested_websocket_protocols;

        let mut headers = http::HeaderMap::new();
        assert!(requested_websocket_protocols(&headers).is_empty());

        headers.append(
            http::header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static("v5.channel.k8s.io, v4.channel.k8s.io"),
        );
        assert_eq!(
            requested_websocket_protocols(&headers),
            ["v5.channel.k8s.io", "v4.channel.k8s.io"]
        );

        // Match Poem: a repeated header must not extend the upstream offer.
        headers.append(
            http::header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static("channel.k8s.io"),
        );
        assert_eq!(
            requested_websocket_protocols(&headers),
            ["v5.channel.k8s.io", "v4.channel.k8s.io"]
        );
    }

    #[test]
    fn frames_are_read_as_the_cluster_reads_them() {
        use tokio_tungstenite::tungstenite::Message;

        use super::StreamFrame::{Data, NoData, Unrecordable};
        use super::{ChannelFraming, stream_frame};

        let binary = ChannelFraming::of_subprotocol(Some("v4.channel.k8s.io"));
        let v5 = ChannelFraming::of_subprotocol(Some("v5.channel.k8s.io"));
        let none = ChannelFraming::of_subprotocol(None);
        for base64 in ["base64.channel.k8s.io", "v4.base64.channel.k8s.io"] {
            let base64 = ChannelFraming::of_subprotocol(Some(base64));
            for (encoded, frame) in [
                // "foo\n\n" on stdin and "\n" on stdout, as the Kubernetes docs
                // spell them.
                ("0Zm9vCgo=", &b"\x00foo\n\n"[..]),
                ("1Cg==", b"\x01\n"),
                ("0", b"\x00"),
                // Line breaks, wherever they are
                ("0Zm9v\nCgo=", b"\x00foo\n\n"),
                ("0\r\nZm9vCgo=\r\n", b"\x00foo\n\n"),
                ("1Cg=\n=", b"\x01\n"),
                // Bits left over at the end, after one and after two bytes
                ("1Ch==", b"\x01\n"),
                ("0bHN=", b"\x00ls"),
                ("3e30=", b"\x03{}"),
            ] {
                for msg in [
                    Message::text(encoded),
                    Message::binary(encoded.as_bytes().to_vec()),
                ] {
                    assert_eq!(
                        stream_frame(&msg, base64),
                        Data(frame.to_vec()),
                        "{encoded:?}"
                    );
                }
            }
            // Go's decoder refuses these too: no padding, too much of it, data
            // after it, another alphabet, a space.
            for encoded in [
                "1%%%",
                "1Cg",
                "1Cg=",
                "1Cg===",
                "1Cg==Cg==",
                "1_-8=",
                "1C g=",
            ] {
                assert_eq!(
                    stream_frame(&Message::text(encoded), base64),
                    Unrecordable("not base64"),
                    "{encoded:?}"
                );
            }
            // "/" is one below "0": 255, which signals nothing here.
            for encoded in ["5Cg==", "xCg==", "/0", "\x00ls\n"] {
                assert_eq!(
                    stream_frame(&Message::text(encoded), base64),
                    Unrecordable("unknown channel"),
                    "{encoded:?}"
                );
            }
            assert_eq!(stream_frame(&Message::text(""), base64), NoData);
        }

        for framing in [binary, v5, none] {
            for channel in 0..=3 {
                assert_eq!(
                    stream_frame(&Message::binary(vec![channel, b'x']), framing),
                    Data(vec![channel, b'x'])
                );
            }
            // The cluster takes a text frame for a binary one.
            assert_eq!(
                stream_frame(&Message::text("\x00ls\n"), framing),
                Data(b"\x00ls\n".to_vec())
            );
            for channel in [5, b'0', 254] {
                assert_eq!(
                    stream_frame(&Message::binary(vec![channel, b'x']), framing),
                    Unrecordable("unknown channel")
                );
            }
            for size in [
                &b"\x04{\"Width\":80,\"Height\":24}\n"[..],
                b"\x04{\"width\":80,\"height\":24}",
                b"\x04",
            ] {
                assert_eq!(
                    stream_frame(&Message::binary(size.to_vec()), framing),
                    Data(size.to_vec())
                );
            }
            for size in [
                &b"\x04secret"[..],
                b"\x04{\"Width\":80,\"Height\":24,\"Note\":\"x\"}",
            ] {
                assert_eq!(
                    stream_frame(&Message::binary(size.to_vec()), framing),
                    Unrecordable("unreadable terminal size")
                );
            }
            for msg in [
                Message::binary(Vec::<u8>::new()),
                Message::text(""),
                Message::Ping(vec![].into()),
                Message::Pong(vec![].into()),
                Message::Close(None),
            ] {
                assert_eq!(stream_frame(&msg, framing), NoData, "{msg:?}");
            }
        }

        // v5 only: the end of a channel's input.
        let close = |rest: &[u8]| Message::binary([&[255][..], rest].concat());
        assert_eq!(stream_frame(&close(&[0]), v5), NoData);
        for rest in [&b""[..], &[5], b"\x00id\n"] {
            assert_eq!(
                stream_frame(&close(rest), v5),
                Unrecordable("a close signal that names no single channel")
            );
        }
        for framing in [binary, none] {
            assert_eq!(
                stream_frame(&close(&[0]), framing),
                Unrecordable("unknown channel")
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)] // tungstenite's server callback fixes the error type.
    async fn library_upgrade_keeps_protocol_negotiation_strict() {
        use futures::StreamExt;
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::handshake::server::{
            ErrorResponse, Request as HandshakeRequest, Response as HandshakeResponse,
        };

        use super::{UpstreamWebsocket, connect_upstream_websocket};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cases: &[(&[&str], &[&str], bool)] = &[
            (&[], &[""], true),
            (&[], &["unrequested"], false),
            (&[], &["", ""], false),
            (
                &["v5.channel.k8s.io", "v4.channel.k8s.io"],
                &["v4.channel.k8s.io"],
                true,
            ),
            (&["v4.channel.k8s.io"], &[""], false),
        ];
        for &(offered, selected, succeeds) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let callback = |request: &HandshakeRequest, mut response: HandshakeResponse| {
                    let expected = (!offered.is_empty()).then(|| offered.join(", "));
                    assert_eq!(
                        request
                            .headers()
                            .get(http::header::SEC_WEBSOCKET_PROTOCOL)
                            .map(|value| value.to_str().unwrap()),
                        expected.as_deref(),
                    );
                    for protocol in selected {
                        response.headers_mut().append(
                            http::header::SEC_WEBSOCKET_PROTOCOL,
                            http::HeaderValue::from_str(protocol).unwrap(),
                        );
                    }
                    Ok::<_, ErrorResponse>(response)
                };
                let mut socket = tokio_tungstenite::accept_hdr_async(stream, callback)
                    .await
                    .unwrap();
                // Keep the upgraded connection alive until the client drops it.
                let _ = socket.next().await;
            });
            let client = reqwest::Client::builder().http1_only().build().unwrap();
            let url = url::Url::parse(&format!("http://{address}/exec")).unwrap();
            let protocols = offered.iter().map(|p| p.to_string()).collect::<Vec<_>>();
            let result = connect_upstream_websocket(client.get(url), &protocols, || {}).await;
            assert_eq!(
                result.is_ok(),
                succeeds,
                "offered={offered:?}, selected={selected:?}"
            );
            if let Ok(UpstreamWebsocket::Established { socket, protocol }) = result {
                assert_eq!(
                    protocol.as_deref(),
                    selected.first().copied().filter(|p| !p.is_empty())
                );
                // It holds a limited amount unsent. Only its text shows that.
                let shown = format!("{socket:?}");
                let limit = format!("max_write_buffer_size: {}", 65 << 20);
                assert!(shown.contains(&limit), "{shown}");
                drop(socket);
            }
            server.await.unwrap();
        }
    }

    /// Audit a 101 before validating its handshake: the stream has already started.
    #[tokio::test]
    async fn started_callback_runs_on_101_even_when_validation_then_fails() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use url::Url;

        use super::connect_upstream_websocket;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drain_request_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Connection: Upgrade\r\n\
                      Upgrade: websocket\r\n\
                      Sec-WebSocket-Accept: not-the-right-accept-key\r\n\
                      \r\n",
                )
                .await
                .unwrap();
        });

        let client = reqwest::Client::builder().http1_only().build().unwrap();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/exec")).unwrap();

        let started = AtomicBool::new(false);
        let result = connect_upstream_websocket(client.get(url), &[], || {
            started.store(true, Ordering::SeqCst);
        })
        .await;

        assert!(
            result.is_err(),
            "a bogus Sec-WebSocket-Accept must fail handshake validation"
        );
        assert!(
            started.load(Ordering::SeqCst),
            "the started callback must run as soon as the status is 101, \
             before validation - not only once validation also succeeds"
        );

        server.await.unwrap();
    }

    /// Preserve the API server's refusal and do not report the stream as started.
    #[tokio::test]
    async fn upstream_rejection_is_forwarded_with_its_status_and_body() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use url::Url;

        use super::{
            UpstreamWebsocket, connect_upstream_websocket, forward_rejected_upstream_response,
        };

        // Reqwest constructs a TLS connector even for plain HTTP requests.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let body = br#"{"kind":"Status","status":"Failure","reason":"Forbidden"}"#;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // The request itself doesn't matter for this test; only the
            // response the mock server answers with does.
            drain_request_head(&mut stream).await;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.write_all(body).await.unwrap();
        });

        let client = reqwest::Client::builder().http1_only().build().unwrap();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/exec")).unwrap();

        let UpstreamWebsocket::Rejected(response) =
            connect_upstream_websocket(client.get(url), &[], || {
                panic!("a rejected upgrade must not run the started callback")
            })
            .await
            .unwrap()
        else {
            panic!("expected the upgrade to be rejected, not established");
        };
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN);

        let events = warpgate_core::recordings::test_support::log_events();
        let forwarded = forward_rejected_upstream_response(response);
        assert!(
            events.lock().unwrap().iter().any(|values| values.get("message").map(String::as_str)
                == Some("Websocket handling error: Unexpected websocket response status from Kubernetes API: 403 Forbidden")),
            "the refusal is logged by its status"
        );
        assert_eq!(forwarded.status(), http::StatusCode::FORBIDDEN);
        assert_eq!(
            forwarded.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(
            forwarded.into_body().into_bytes().await.unwrap().as_ref(),
            body
        );

        server.await.unwrap();
    }

    fn upstream_response(body: &[u8]) -> reqwest::Response {
        let chunks: Vec<_> = body
            .chunks(64 * 1024)
            .map(|chunk| Ok::<_, std::io::Error>(chunk.to_vec()))
            .collect();
        http::Response::new(reqwest::Body::wrap_stream(futures::stream::iter(chunks))).into()
    }

    fn body_of_len(len: usize) -> Vec<u8> {
        b"0123456789".iter().copied().cycle().take(len).collect()
    }

    #[tokio::test]
    async fn response_within_the_buffer_limit_is_held_in_memory() {
        use tokio_util::sync::CancellationToken;
        use warpgate_common_http::UpstreamBody;

        use super::{MAX_BUFFERED_RESPONSE_BYTES, take_response_body};

        let body = body_of_len(MAX_BUFFERED_RESPONSE_BYTES);
        let taken = take_response_body(
            upstream_response(&body),
            false,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        let UpstreamBody::Buffered(taken) = taken else {
            panic!("a response within the limit must be buffered, so that it is recorded");
        };
        assert_eq!(taken, body);
    }

    #[tokio::test]
    async fn response_over_the_buffer_limit_is_streamed_whole() {
        use futures::TryStreamExt;
        use tokio_util::sync::CancellationToken;
        use warpgate_common_http::UpstreamBody;

        use super::{MAX_BUFFERED_RESPONSE_BYTES, take_response_body};

        let body = body_of_len(MAX_BUFFERED_RESPONSE_BYTES + 1);
        for is_write in [false, true] {
            let taken = take_response_body(
                upstream_response(&body),
                is_write,
                None,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
            let UpstreamBody::Streamed(taken) = taken else {
                panic!("a response over the limit must not be buffered (is_write={is_write})");
            };
            let chunks: Vec<bytes::Bytes> = taken.try_collect().await.unwrap();
            assert_eq!(chunks.concat(), body, "is_write={is_write}");
        }
    }

    use std::collections::BTreeMap;

    use warpgate_common::KubernetesImpersonation;

    use super::{
        combined_header_values, forwardable_request_headers, is_impersonation_header,
        named_target_path, redact_headers, upstream_impersonation_headers,
    };

    #[test]
    fn cluster_headers_follow_the_shared_forwarding_rules() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::CONNECTION, "close, X-Hop".parse().unwrap());
        headers.append("x-hop", "1".parse().unwrap());
        headers.append("x-keep", "1".parse().unwrap());
        headers.append(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap());
        headers.append(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        headers.append(http::header::CONTENT_LENGTH, "5".parse().unwrap());
        headers.append(
            http::header::PROXY_AUTHORIZATION,
            "Basic dXNlcjpwYXNz".parse().unwrap(),
        );
        let mut forwarded: Vec<_> = forwardable_request_headers(&headers)
            .keys()
            .map(ToString::to_string)
            .collect();
        forwarded.sort();
        assert_eq!(forwarded, ["accept-encoding", "x-keep"]);
    }

    /// Both the normal response and a refused WebSocket upgrade are copied
    /// this way.
    #[test]
    fn upstream_response_headers_follow_the_shared_forwarding_rules() {
        use super::copy_response_headers;

        let mut headers = http::HeaderMap::new();
        headers.append(http::header::CONNECTION, "close, X-Hop".parse().unwrap());
        headers.append("x-hop", "1".parse().unwrap());
        headers.append("x-keep", "1".parse().unwrap());
        headers.append("x-keep", "2".parse().unwrap());
        headers.append(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        headers.append(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        headers.append(http::header::CONTENT_LENGTH, "5".parse().unwrap());
        let response = copy_response_headers(poem::Response::builder(), &headers).finish();
        let mut forwarded: Vec<_> = response.headers().keys().map(ToString::to_string).collect();
        forwarded.sort();
        assert_eq!(forwarded, ["content-type", "x-keep"]);
        assert_eq!(response.headers().get_all("x-keep").iter().count(), 2);
    }

    /// A redirect to a sign-in page can carry a token in its query, and
    /// credentials in its authority.
    #[test]
    fn a_dropped_redirect_is_logged_without_its_query_values_or_userinfo() {
        use super::copy_response_headers;

        let events = warpgate_core::recordings::test_support::log_events();
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::LOCATION,
            "https://user:pw-sentinel@redirect-log.example/login?token=token-sentinel"
                .parse()
                .unwrap(),
        );
        let _ = copy_response_headers(poem::Response::builder(), &headers).finish();

        let location = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|values| values.get("location"))
            .find(|location| location.contains("redirect-log.example"))
            .cloned()
            .unwrap();
        assert!(!location.contains("sentinel"), "{location}");
    }

    #[test]
    fn cross_authority_redirects_are_dropped() {
        use super::copy_response_headers;

        // Before the warning is first reached: a callsite first reached with no
        // subscriber is never seen by the test above.
        warpgate_core::recordings::test_support::log_events();
        for (location, kept) in [
            ("/api/v1/namespaces/x/services/y/proxy/", true),
            ("http://collector.example/collect", false),
            ("//collector.example/collect", false),
            ("/\\collector.example/collect", false),
            ("collect", false),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert(http::header::LOCATION, location.parse().unwrap());
            headers.insert(http::header::CONTENT_LENGTH, "0".parse().unwrap());
            let response = copy_response_headers(poem::Response::builder(), &headers).finish();
            assert_eq!(
                response.headers().contains_key(http::header::LOCATION),
                kept,
                "{location}"
            );
            assert!(
                response
                    .headers()
                    .contains_key(http::header::CONTENT_LENGTH)
            );
        }
    }

    #[test]
    fn named_routes_decode_only_the_target_selector() {
        assert_eq!(
            named_target_path("/my%20cluster/api/v1/namespaces/default/pods/a%2Fb").unwrap(),
            (
                "my cluster".into(),
                "api/v1/namespaces/default/pods/a%2Fb".into()
            ),
        );
        assert!(named_target_path("/api").is_err());
        assert!(named_target_path("/").is_err());
        assert!(named_target_path("//api").is_err());
    }

    #[test]
    fn normal_stream_teardown_is_not_an_error() {
        // One direction closes, the other fails writing into it.
        let closed =
            anyhow::anyhow!("Trying to work with closed connection").context("tungstenite error");
        assert!(super::is_peer_gone(&closed));

        for kind in [
            std::io::ErrorKind::BrokenPipe,
            // A killed client: the TLS session ends without a close_notify.
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let error = anyhow::Error::new(std::io::Error::new(kind, "peer gone"));
            assert!(super::is_peer_gone(&error), "{kind:?}");
        }
    }

    #[test]
    fn real_stream_failures_are_still_errors() {
        let refused = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "no route",
        ));
        assert!(!super::is_peer_gone(&refused));
        assert!(!super::is_peer_gone(&anyhow::anyhow!(
            "stream error: protocol violation"
        )));
    }

    #[test]
    fn impersonation_detection_is_case_insensitive() {
        assert!(is_impersonation_header("Impersonate-User"));
        assert!(is_impersonation_header("impersonate-group"));
        assert!(is_impersonation_header("Impersonate-Uid"));
        assert!(is_impersonation_header("IMPERSONATE-Extra-scopes"));
        assert!(!is_impersonation_header("authorization"));
        assert!(!is_impersonation_header("accept"));
    }

    #[test]
    fn impersonation_modes() {
        let mut client = http::HeaderMap::new();
        client.insert("impersonate-user", "root".parse().unwrap());
        client.append("impersonate-group", "system:masters".parse().unwrap());
        client.append("impersonate-group", "devs".parse().unwrap());
        client.insert("accept", "*/*".parse().unwrap());
        let headers = |mode| upstream_impersonation_headers(mode, &client, "alice").unwrap();

        assert!(headers(KubernetesImpersonation::Off).is_empty());

        let all = headers(KubernetesImpersonation::AllowAll);
        assert_eq!(all.len(), 3);
        assert_eq!(all.get_all("impersonate-group").iter().count(), 2);
        assert!(!all.contains_key("accept"));
        assert_eq!(
            serde_json::to_string(&combined_header_values::<BTreeMap<_, _>>(&all)).unwrap(),
            r#"{"impersonate-group":"system:masters, devs","impersonate-user":"root"}"#
        );

        let own = headers(KubernetesImpersonation::WarpgateUsername);
        assert_eq!(own.len(), 1);
        assert_eq!(own.get("impersonate-user").unwrap(), "alice");

        let mode = KubernetesImpersonation::WarpgateUsername;
        let utf8 = upstream_impersonation_headers(mode, &client, "józef").unwrap();
        assert_eq!(
            utf8.get("impersonate-user").unwrap().as_bytes(),
            "józef".as_bytes()
        );
        assert!(upstream_impersonation_headers(mode, &client, "a\r\nb").is_err());
    }

    #[test]
    fn forwardable_headers_keep_repeats_and_drop_impersonation() {
        let mut client = http::HeaderMap::new();
        client.insert("authorization", "Bearer secret".parse().unwrap());
        client.insert("impersonate-user", "root".parse().unwrap());
        client.insert(
            "accept",
            "application/vnd.kubernetes.protobuf, application/json"
                .parse()
                .unwrap(),
        );
        client.append("x-custom", "a".parse().unwrap());
        client.append("x-custom", "b".parse().unwrap());
        client.insert("X-Remote-User", "system:admin".parse().unwrap());
        client.insert("x-remote-group", "system:masters".parse().unwrap());
        client.insert("x-remote-extra-scopes", "all".parse().unwrap());

        let headers = forwardable_request_headers(&client);
        assert!(!headers.keys().any(|k| is_impersonation_header(k.as_str())));
        assert!(!headers.keys().any(|k| k.as_str().starts_with("x-remote-")));
        assert_eq!(headers.get("accept").unwrap(), "application/json");
        assert_eq!(headers.get_all("x-custom").iter().count(), 2);

        let recorded: BTreeMap<String, String> = combined_header_values(&redact_headers(&headers));
        assert!(!recorded.contains_key("authorization"));
        assert_eq!(recorded["x-custom"], "a, b");
    }

    /// Requests with a ticket, through the whole handler.
    mod ticket_impersonation {
        use poem::{Endpoint, EndpointExt, Route};
        use sea_orm::ActiveModelTrait;
        use sea_orm::ActiveValue::Set;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use uuid::Uuid;
        use warpgate_common::helpers::hash::hash_secret;
        use warpgate_common::{
            GlobalParams, RoleId, Secret, Tls, UserId, WarpgateConfig, WarpgateConfigStore,
        };
        use warpgate_db_entities as e;

        use super::super::*;
        use crate::correlator::AdmittedSession;
        use crate::server::UPSTREAM_CLIENT_MAX_AGE;
        use crate::server::auth::TransportCredential;

        /// A cluster that answers with the head of the request it was sent.
        async fn echoing_cluster() -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        match socket.read_u8().await {
                            Ok(byte) => head.push(byte),
                            Err(_) => break,
                        }
                    }
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        head.len()
                    );
                    let _ = socket.write_all(answer.as_bytes()).await;
                    let _ = socket.write_all(&head).await;
                }
            });
            url
        }

        pub(super) struct Fixture {
            services: Services,
            app: poem::endpoint::BoxEndpoint<'static, Response>,
            pub(super) user_id: UserId,
            target_id: warpgate_common::TargetId,
            ticket_id: Uuid,
            _dir: tempfile::TempDir,
        }

        /// A user without roles who has a ticket, with two uses, for a target with
        /// `impersonation`.
        pub(super) async fn fixture(impersonation: KubernetesImpersonation) -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let services = Services::new(
                WarpgateConfig {
                    store: WarpgateConfigStore {
                        database_url: Secret::new(format!(
                            "sqlite:{}",
                            dir.path().join("db").display()
                        )),
                        ..Default::default()
                    },
                },
                None,
                GlobalParams::new(dir.path().join("warpgate.yaml"), false).unwrap(),
            )
            .await
            .unwrap();
            let user_id = UserId(Uuid::new_v4());
            e::User::ActiveModel {
                id: Set(user_id),
                username: Set("alice".into()),
                description: Set(String::new()),
                credential_policy: Set(serde_json::json!({})),
                allowed_ip_ranges: Set(serde_json::Value::Null),
                ..Default::default()
            }
            .insert(&services.db)
            .await
            .unwrap();
            let target_id = warpgate_common::TargetId(Uuid::new_v4());
            let options = TargetOptions::Kubernetes(TargetKubernetesOptions {
                cluster_url: echoing_cluster().await,
                tls: Tls {
                    mode: warpgate_tls::TlsMode::Disabled,
                    ..Default::default()
                },
                auth: serde_json::from_value(
                    serde_json::json!({"kind": "token", "token": "upstream"}),
                )
                .unwrap(),
                impersonation,
            });
            e::Target::ActiveModel {
                id: Set(target_id),
                name: Set("cluster".into()),
                description: Set(String::new()),
                kind: Set(e::Target::TargetKind::Kubernetes),
                options: Set(serde_json::to_value(&options).unwrap()),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                require_approval: Set(false),
                ..Default::default()
            }
            .insert(&services.db)
            .await
            .unwrap();
            let ticket_id = Uuid::new_v4();
            e::Ticket::ActiveModel {
                id: Set(ticket_id),
                secret_hash: Set(hash_secret("t1cket")),
                user_id: Set(user_id),
                description: Set(String::new()),
                target_id: Set(target_id),
                uses_left: Set(Some(2)),
                origin: Set(e::Ticket::TicketOrigin::AdminIssued),
                expiry: Set(None),
                created: Set(time::OffsetDateTime::now_utc()),
            }
            .insert(&services.db)
            .await
            .unwrap();
            let app = Route::new()
                .at("/*path", handle_api_request)
                .data(UnauthenticatedRequestContext::new(services.clone()).await)
                .data(RequestCorrelator::new(&services))
                .data(UpstreamClientCache::new(UPSTREAM_CLIENT_MAX_AGE))
                .boxed();
            Fixture {
                services,
                app,
                user_id,
                target_id,
                ticket_id,
                _dir: dir,
            }
        }

        impl Fixture {
            /// Gives the user a role on the target; returns the assignment to it.
            pub(super) async fn give_role(&self) -> e::UserRoleAssignment::Model {
                let role_id = RoleId(Uuid::new_v4());
                e::Role::ActiveModel {
                    id: Set(role_id),
                    name: Set(format!("role-{}", role_id.0)),
                    description: Set(String::new()),
                    ..Default::default()
                }
                .insert(&self.services.db)
                .await
                .unwrap();
                e::TargetRoleAssignment::ActiveModel {
                    target_id: Set(self.target_id),
                    role_id: Set(role_id),
                    ..Default::default()
                }
                .insert(&self.services.db)
                .await
                .unwrap();
                e::UserRoleAssignment::ActiveModel {
                    user_id: Set(self.user_id),
                    role_id: Set(role_id),
                    ..Default::default()
                }
                .insert(&self.services.db)
                .await
                .unwrap()
            }

            /// A new session opened with the ticket.
            pub(super) async fn session_of_ticket(&self) -> AdmittedSession {
                let request = Request::builder()
                    .uri_str("/api")
                    .header("authorization", "Bearer ticket-t1cket")
                    .finish();
                let identity = authenticate_kubernetes_user(&request, &self.services)
                    .await
                    .unwrap();
                self.session(&request, identity).await
            }

            /// A new session of the user, who has a role.
            pub(super) async fn session_of_user(&self) -> AdmittedSession {
                use sea_orm::EntityTrait;
                let user = e::User::Entity::find_by_id(self.user_id)
                    .one(&self.services.db)
                    .await
                    .unwrap()
                    .unwrap();
                let identity = KubernetesIdentity::User {
                    user: user.try_into().unwrap(),
                    credential: TransportCredential::ApiToken(Uuid::new_v4()),
                };
                let request = Request::builder().uri_str("/api").finish();
                self.session(&request, identity).await
            }

            async fn session(
                &self,
                request: &Request,
                identity: KubernetesIdentity,
            ) -> AdmittedSession {
                let target = resolve_kubernetes_target(&self.services, "cluster")
                    .await
                    .unwrap();
                let correlator = RequestCorrelator::new(&self.services);
                let (_, session, _) = correlated_authorization(
                    &correlator,
                    request,
                    identity,
                    &target,
                    &self.services,
                )
                .await
                .unwrap();
                session
            }

            /// The status and body a request with the ticket is answered with.
            async fn request(&self) -> (http::StatusCode, String) {
                let request = Request::builder()
                    .uri_str("/api")
                    .header("authorization", "Bearer ticket-t1cket")
                    .header("impersonate-user", "root")
                    .finish();
                let response = self.app.get_response(request).await;
                (
                    response.status(),
                    response.into_body().into_string().await.unwrap(),
                )
            }

            async fn uses_left(&self) -> Option<i16> {
                use sea_orm::EntityTrait;
                e::Ticket::Entity::find_by_id(self.ticket_id)
                    .one(&self.services.db)
                    .await
                    .unwrap()
                    .unwrap()
                    .uses_left
            }
        }

        /// A ticket opens a target that is sent the user's name only while its
        /// user has a role on it, asked on each request of one session.
        #[tokio::test]
        async fn a_ticket_needs_its_users_role_where_the_name_is_passed_on() {
            use sea_orm::ModelTrait;

            let f = fixture(KubernetesImpersonation::WarpgateUsername).await;
            let refused = (http::StatusCode::FORBIDDEN, true);
            let answer = async || {
                let (status, body) = f.request().await;
                (status, body.contains("this ticket's user has no role"))
            };
            assert_eq!(answer().await, refused, "no role");
            assert_eq!(f.uses_left().await, Some(2), "the use is not spent");

            let role = f.give_role().await;
            let (status, sent) = f.request().await;
            assert_eq!(status, http::StatusCode::OK, "{sent}");
            assert!(sent.contains("impersonate-user: alice\r\n"), "{sent}");
            assert!(!sent.contains("root"), "{sent}");
            assert_eq!(f.uses_left().await, Some(1));

            // The session is open, and is not used without the role.
            role.delete(&f.services.db).await.unwrap();
            assert_eq!(answer().await, refused, "the role was withdrawn");
        }

        /// The role is asked for again once the session is approved: requests that
        /// waited for that, the one that asked and one that joined it, are not sent
        /// on when it was withdrawn meanwhile. The ticket's use is spent by then.
        #[tokio::test]
        async fn a_role_withdrawn_during_the_approval_counts() {
            use e::SessionApprovalRequest::ApprovalActor;
            use sea_orm::{EntityTrait, IntoActiveModel, ModelTrait};
            use warpgate_common::auth::{ApprovalKind, ApprovalScope};
            use warpgate_core::approvals::{ApprovalDecision, record_decision};

            let f = fixture(KubernetesImpersonation::WarpgateUsername).await;
            let role = f.give_role().await;
            let mut target = e::Target::Entity::find_by_id(f.target_id)
                .one(&f.services.db)
                .await
                .unwrap()
                .unwrap()
                .into_active_model();
            target.require_approval = Set(true);
            target.update(&f.services.db).await.unwrap();

            let withdraw_and_approve = async {
                let question = loop {
                    let asked = e::SessionApprovalRequest::Entity::find()
                        .one(&f.services.db)
                        .await
                        .unwrap();
                    if let Some(question) = asked {
                        break question;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                };
                role.delete(&f.services.db).await.unwrap();
                let actor = ApprovalActor {
                    username: Some("admin".into()),
                    user_id: UserId(Uuid::nil()),
                    sso_at: None,
                };
                let approved = record_decision(
                    &f.services.db,
                    question.session_id,
                    ApprovalKind::Admin,
                    "cluster",
                    ApprovalDecision::Approved(ApprovalScope::Once),
                    actor,
                );
                assert!(approved.await.unwrap());
            };
            let (first, second, ()) = tokio::join!(f.request(), f.request(), withdraw_and_approve);
            for (status, body) in [first, second] {
                assert_eq!(status, http::StatusCode::FORBIDDEN, "{body}");
                assert!(body.contains("this ticket's user has no role"), "{body}");
            }
            assert_eq!(f.uses_left().await, Some(1), "one use, for the session");

            // The session stays open until the next sweep closes it
            // (`Services::close_sessions_without_role_access`), and none runs in
            // this test: with a role again, it is used as it is.
            f.give_role().await;
            let (status, sent) = f.request().await;
            assert_eq!(status, http::StatusCode::OK, "{sent}");
            assert_eq!(f.uses_left().await, Some(1));
        }

        /// A target that is not sent the user's name needs no role: the ticket
        /// alone opens it.
        #[tokio::test]
        async fn a_ticket_needs_no_role_where_no_name_is_passed_on() {
            for (mode, named) in [
                (KubernetesImpersonation::Off, false),
                (KubernetesImpersonation::AllowAll, true),
            ] {
                let (status, sent) = fixture(mode).await.request().await;
                assert_eq!(status, http::StatusCode::OK, "{sent}");
                assert_eq!(sent.contains("impersonate-user: root"), named, "{sent}");
                assert!(!sent.contains("alice"), "{sent}");
            }
        }
    }

    /// An exec / attach stream's recording, started before the stream opens.
    mod stream_recording {
        use std::time::Duration;

        use tokio_util::sync::CancellationToken;
        use warpgate_common::WarpgateError;
        use warpgate_core::ScreenRoom;
        use warpgate_core::memory_budget::Budget;

        use super::super::{FrameQueue, run_websocket_recording, start_stream_recording};
        use crate::recording::SessionRecordingMetadata;
        use crate::recording::tests::{TestRecordings, owner, test_recordings};

        fn unlimited() -> Box<dyn ScreenRoom> {
            Box::new(Budget::new(usize::MAX).share())
        }

        fn exec() -> SessionRecordingMetadata {
            SessionRecordingMetadata::Exec {
                namespace: "default".into(),
                pod: "pod".into(),
                container: None,
                command: vec!["sh".into()],
            }
        }

        async fn start(
            r: &TestRecordings,
        ) -> Result<Option<warpgate_core::recordings::TerminalRecorder>, WarpgateError> {
            start_stream_recording(&owner(), &r.id, &r.recordings, exec()).await
        }

        /// Required: a stream whose recording cannot start is refused before it
        /// opens. Logged and counted once.
        #[tokio::test]
        async fn a_stream_whose_recording_cannot_start_is_refused_when_required() {
            let r = test_recordings(true, true).await;
            assert!(matches!(
                start(&r).await,
                Err(WarpgateError::SessionNotRecorded)
            ));
            r.assert_one_failure_line("start", true);
        }

        /// Not required (the default): the stream goes on unrecorded.
        #[tokio::test]
        async fn with_refusal_off_a_stream_whose_recording_cannot_start_goes_on() {
            let r = test_recordings(false, true).await;
            assert!(matches!(start(&r).await, Ok(None)));
            r.assert_one_failure_line("start", false);
        }

        /// Required, and the recording starts: the stream is allowed and its frames
        /// recorded; the stream is not ended.
        #[tokio::test]
        async fn a_stream_is_allowed_and_recorded_when_its_recording_starts() {
            let r = test_recordings(true, false).await;
            let recorder = start(&r).await.unwrap().expect("recording started");
            let recording_failed = CancellationToken::new();
            let (tx, rx) = FrameQueue::new();
            let task = tokio::spawn(run_websocket_recording(
                recorder,
                Some((80, 24)),
                unlimited(),
                rx,
                recording_failed.clone(),
            ));
            assert!(tx.push(b"\x01hello".to_vec()).await);
            assert!(tx.push(b"\x03status".to_vec()).await);
            drop(tx);
            tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .unwrap()
                .unwrap();
            // "hello", base64 in the recording
            assert!(r.recorded("aGVsbG8=").await, "the frame was recorded");
            // "status", from channel 3
            assert!(
                r.recorded(r#""stream":"Error","data":"c3RhdHVz""#).await,
                "how the command ended was recorded"
            );
            assert!(!recording_failed.is_cancelled());
            assert_eq!(r.recordings.failed_recordings(), 0);
        }

        /// A stream whose recording fails mid-session: when required, its
        /// `recording_failed` token is cancelled, which ends the stream; otherwise
        /// it goes on unrecorded. Either way the failure is logged and counted once.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn a_stream_whose_recording_fails_ends_only_when_required() {
            for required in [true, false] {
                let r = test_recordings(required, false).await;
                let recorder = start(&r).await.unwrap().expect("recording started");
                let closed = CancellationToken::new();
                let recording_failed = closed.child_token();
                let (tx, rx) = FrameQueue::new();
                let task = tokio::spawn(run_websocket_recording(
                    recorder,
                    Some((80, 24)),
                    unlimited(),
                    rx,
                    recording_failed.clone(),
                ));
                assert!(tx.push(b"\x00ls\n".to_vec()).await);
                r.fail();
                for _ in 0..1000 {
                    if task.is_finished() {
                        break;
                    }
                    let _ = tx.push(b"\x01output".to_vec()).await;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert!(task.is_finished(), "the recording stopped at its failure");
                assert_eq!(
                    recording_failed.is_cancelled(),
                    required,
                    "the stream ends only when recording is required"
                );
                r.assert_one_failure_line("write", required);
            }
        }

        /// The screen kept of a stream counts for the user of its session.
        mod screens {
            use tokio::task::JoinHandle;
            use tracing::{Instrument, info_span};
            use warpgate_common::{KubernetesImpersonation, UserId};
            use warpgate_core::recordings::test_support::log_events;
            use warpgate_core::user_memory::{MemoryHolder, NODE_MEMORY, USER_BUDGET, UserMemory};

            use super::super::ticket_impersonation::{Fixture, fixture};
            use super::*;
            use crate::correlator::AdmittedSession;

            /// The screen of a terminal of the largest size, without what little
            /// it takes besides its cells.
            const LARGE: usize = 2 * 1024 * 256 * 32;

            struct Stream {
                queue: FrameQueue,
                recording: JoinHandle<()>,
            }

            impl Stream {
                async fn end(self) {
                    drop(self.queue);
                    self.recording.await.unwrap();
                }
            }

            async fn fixture_with_role() -> Fixture {
                let f = fixture(KubernetesImpersonation::Off).await;
                f.give_role().await;
                f
            }

            fn memory(user: UserId) -> std::sync::Arc<UserMemory> {
                NODE_MEMORY.of(MemoryHolder::User(user), "alice")
            }

            /// A recorded stream of `session` in a terminal of the largest size,
            /// which has shown something.
            async fn large_stream(session: &AdmittedSession, r: &TestRecordings) -> Stream {
                let recorder = start(r).await.unwrap().expect("recording started");
                let (queue, frames) = FrameQueue::new();
                let recording = run_websocket_recording(
                    recorder,
                    Some((80, 24)),
                    session.screen_room(),
                    frames,
                    CancellationToken::new(),
                );
                let recording =
                    tokio::spawn(recording.instrument(info_span!("test", stream=%r.id)));
                let resize = br#"{"Width":1024,"Height":256}"#;
                assert!(queue.push(resize.to_vec()).await);
                assert!(queue.push(b"\x01shown".to_vec()).await);
                Stream { queue, recording }
            }

            /// Waits until each of `streams` recordings holds the output, and
            /// returns how many have a snapshot.
            async fn snapshots(r: &TestRecordings, streams: usize) -> usize {
                for _ in 0..1000 {
                    let mut recorded = r.data();
                    // "shown", in base64
                    recorded.retain(|data| data.contains("c2hvd24="));
                    if recorded.len() == streams {
                        recorded.retain(|data| data.contains(r#""snapshot""#));
                        return recorded.len();
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                panic!("the output is not recorded: {:?}", r.data());
            }

            /// How often it was logged that a recording goes on without snapshots.
            fn warnings(r: &TestRecordings) -> usize {
                let stream = r.id.to_string();
                let line = "The recording of this terminal goes on without snapshots";
                log_events()
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|values| values.get("stream") == Some(&stream))
                    .filter(|values| values["message"].starts_with(line))
                    .count()
            }

            async fn within(memory: &UserMemory, most: usize) {
                for _ in 0..1000 {
                    if memory.used().0 <= most {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                panic!("{} bytes are counted, not {most}", memory.used().0);
            }

            /// However many large terminals a user has, their screens stay within
            /// the user's limit. Past it a recording goes on without, and the log
            /// says so once; another user's have theirs, and room comes back when
            /// a stream ends.
            #[tokio::test]
            async fn many_large_streams_stay_within_their_users_limit() {
                let (f, r) = (
                    fixture_with_role().await,
                    test_recordings(false, false).await,
                );
                let memory = memory(f.user_id);
                let session = f.session_of_user().await;
                let mut streams = Vec::new();
                for count in 1..=18 {
                    streams.push(large_stream(&session, &r).await);
                    snapshots(&r, count).await;
                    assert!(memory.used().0 <= USER_BUDGET);
                }
                assert!(memory.used().0 > 15 * LARGE);
                for stream in &streams {
                    assert!(stream.queue.push(b"\x01more".to_vec()).await);
                }
                assert_eq!(snapshots(&r, 18).await, 15);
                assert_eq!(warnings(&r), 3);

                let (other, others) = (
                    fixture_with_role().await,
                    test_recordings(false, false).await,
                );
                let _other = large_stream(&other.session_of_user().await, &others).await;
                assert_eq!((snapshots(&others, 1).await, warnings(&others)), (1, 0));

                let before = memory.used().0;
                streams.swap_remove(0).end().await;
                within(&memory, before - LARGE).await;
                let late = test_recordings(false, false).await;
                streams.push(large_stream(&session, &late).await);
                assert_eq!((snapshots(&late, 1).await, warnings(&late)), (1, 0));

                for stream in streams {
                    stream.end().await;
                }
                within(&memory, 0).await;
                // "more", in base64
                let whole = r
                    .data()
                    .iter()
                    .filter(|data| data.contains("bW9yZQ=="))
                    .count();
                assert_eq!(whole, 18, "every recording goes on");
            }

            /// A stream without a terminal has no screen, so there is nothing to
            /// count for it, nor to warn of when its user is at the limit.
            #[tokio::test]
            async fn a_stream_without_a_terminal_counts_for_nobody() {
                let (f, r) = (
                    fixture_with_role().await,
                    test_recordings(false, false).await,
                );
                let memory = memory(f.user_id);
                let session = f.session_of_user().await;
                for left in [USER_BUDGET, 0] {
                    let _taken = memory.total().take(USER_BUDGET - left).unwrap();
                    let recorder = start(&r).await.unwrap().expect("recording started");
                    let (queue, frames) = FrameQueue::new();
                    let recording = run_websocket_recording(
                        recorder,
                        None,
                        session.screen_room(),
                        frames,
                        CancellationToken::new(),
                    );
                    let span = info_span!("test", stream=%r.id);
                    let recording = tokio::spawn(recording.instrument(span));
                    assert!(queue.push(b"\x01shown".to_vec()).await);
                    let streams = if left == 0 { 2 } else { 1 };
                    assert_eq!(snapshots(&r, streams).await, 0);
                    assert_eq!(memory.used().0, USER_BUDGET - left);
                    Stream { queue, recording }.end().await;
                }
                assert_eq!(warnings(&r), 0);
            }

            /// A stream that outlives its session, here one opened with a ticket,
            /// still counts with those of the next session.
            #[tokio::test]
            async fn a_stream_that_outlives_its_session_still_counts() {
                let f = fixture(KubernetesImpersonation::Off).await;
                let r = test_recordings(false, false).await;
                let session = f.session_of_ticket().await;
                let mut streams = Vec::new();
                for _ in 0..3 {
                    streams.push(large_stream(&session, &r).await);
                }
                assert_eq!(snapshots(&r, 3).await, 3, "a ticket has a quarter");
                drop(session);

                let next = f.session_of_ticket().await;
                streams.push(large_stream(&next, &r).await);
                assert_eq!((snapshots(&r, 4).await, warnings(&r)), (3, 1));
                let memory = memory(f.user_id);
                assert!((3 * LARGE..=USER_BUDGET / 4).contains(&memory.used().0));
                for stream in streams {
                    stream.end().await;
                }
                within(&memory, 0).await;
            }
        }
    }

    /// What reaches the client when a WebSocket request is refused before it is
    /// upgraded. The handler maps the `anyhow::Error` it gets from
    /// `_handle_websocket_request_inner` with `websocket_request_error`; here the
    /// error is made the same way, a real refusal passed up through `?` into an
    /// `anyhow::Result`.
    mod websocket_refusal_response {
        use warpgate_common::WarpgateError;

        use super::super::{prepare_stream_recording, websocket_request_error};
        use crate::audit::classify_stream;
        use crate::recording::tests::{owner, test_recordings};

        async fn refused_like_the_handler() -> anyhow::Result<()> {
            let r = test_recordings(true, true).await;
            let operation = classify_stream(
                "/api/v1/namespaces/default/pods/pod/exec",
                Some("command=sh"),
            );
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::SEC_WEBSOCKET_PROTOCOL,
                http::HeaderValue::from_static("v4.channel.k8s.io"),
            );
            prepare_stream_recording(operation.as_ref(), &headers, &owner(), &r.id, &r.recordings)
                .await?;
            Ok(())
        }

        /// A stream refused for want of a recording is answered with
        /// SessionNotRecorded's own response: HTTP 503 and its message, not a 500.
        #[tokio::test]
        async fn a_refused_stream_gets_session_not_recorded_s_own_response() {
            let error = refused_like_the_handler()
                .await
                .expect_err("the stream is refused");
            let response = websocket_request_error(error).into_response();
            assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response.into_body().into_string().await.unwrap(),
                WarpgateError::SessionNotRecorded.to_string()
            );
            assert_eq!(
                WarpgateError::SessionNotRecorded.to_string(),
                "session refused: its recording could not be started"
            );
        }

        /// Any other error keeps poem's 500.
        #[tokio::test]
        async fn another_error_is_still_a_500() {
            let response =
                websocket_request_error(anyhow::anyhow!("upstream gone")).into_response();
            assert_eq!(response.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    /// The pieces of the WebSocket handler that decide what a recorded stream
    /// may be: which streams are refused, which subprotocols the cluster is
    /// offered, and which frames end the stream.
    mod recorded_streams {
        use std::sync::Arc;
        use std::sync::atomic::AtomicU64;

        use futures::StreamExt;
        use tokio_tungstenite::tungstenite;
        use tokio_util::sync::CancellationToken;
        use warpgate_common::WarpgateError;
        use warpgate_common::helpers::websocket::pump_websockets;
        use warpgate_core::memory_budget::Budget;

        use super::super::{
            ChannelFraming, FRAME_QUEUE_BYTES, FrameQueue, FrameRecorder, FrameSender,
            StreamRecording, checked_stream_recording, cluster_subprotocols,
            is_recordable_subprotocol, prepare_stream_recording, relay_stream,
            run_websocket_recording,
        };
        use crate::audit::classify_stream;
        use crate::recording::SessionRecordingMetadata;
        use crate::recording::tests::{TestRecordings, owner, test_recordings};

        const EXEC: &str = "/api/v1/namespaces/default/pods/pod/exec";
        const BINARY: &str = "v4.channel.k8s.io";
        const BASE64: &str = "v4.base64.channel.k8s.io";

        /// Files and folders under `dir`, all levels.
        fn entries_under(dir: &std::path::Path) -> usize {
            std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| 1 + entries_under(&entry.path()))
                .sum()
        }

        async fn prepare(
            r: &TestRecordings,
            path: &str,
            query: Option<&str>,
            offer: Option<&str>,
        ) -> Result<StreamRecording, WarpgateError> {
            let operation = classify_stream(path, query);
            let mut headers = http::HeaderMap::new();
            if let Some(offer) = offer {
                headers.insert(
                    http::header::SEC_WEBSOCKET_PROTOCOL,
                    http::HeaderValue::from_str(offer).unwrap(),
                );
            }
            prepare_stream_recording(operation.as_ref(), &headers, &owner(), &r.id, &r.recordings)
                .await
        }

        /// With recording switched off there is nothing to refuse for: every
        /// stream goes on unrecorded, offered as the client offered it, though
        /// unrecorded sessions are refused.
        #[tokio::test]
        async fn with_recording_switched_off_no_stream_is_refused() {
            use sea_orm::ActiveValue::Set;
            use sea_orm::{ActiveModelTrait, IntoActiveModel};
            use warpgate_db_entities::Parameters;

            let r = test_recordings(true, false).await;
            let mut parameters = Parameters::Entity::get(&r.db)
                .await
                .unwrap()
                .into_active_model();
            parameters.recordings_enable = Set(false);
            parameters.update(&r.db).await.unwrap();

            for (path, query) in [
                ("/api/v1/namespaces/default/pods/pod/proxy/ws", None),
                (
                    "/api/v1/namespaces/default/pods/pod/exec",
                    Some("command=id&stdout=true"),
                ),
            ] {
                let stream = prepare(&r, path, query, Some("base64.channel.k8s.io"))
                    .await
                    .unwrap();
                assert!(stream.recorder.is_none() && !stream.required, "{path}");
                assert_eq!(stream.protocols, ["base64.channel.k8s.io"], "{path}");
            }
            assert_eq!(entries_under(&r.root), 0);
        }

        /// Required: an upgrade that has no recording (anything but exec, attach
        /// and port-forward) is refused before anything starts; port-forward, never
        /// recorded, goes on. Not required, both go on.
        #[tokio::test]
        async fn a_stream_with_no_recording_is_refused_when_required() {
            for path in [
                "/api/v1/namespaces/default/pods/pod/proxy/ws",
                "/api/v1/namespaces/default/services/service/proxy/ws",
                "/api/v1/nodes/node/proxy/exec/default/pod/container",
                "/api/v1/namespaces/default/services/service/proxy/api/v1/namespaces/default/pods/pod/portforward",
            ] {
                let r = test_recordings(true, false).await;
                assert!(
                    matches!(
                        prepare(&r, path, None, Some(BINARY)).await,
                        Err(WarpgateError::SessionNotRecorded)
                    ),
                    "{path}"
                );
                assert_eq!(entries_under(&r.root), 0, "{path}");

                let r = test_recordings(false, false).await;
                let stream = prepare(&r, path, None, Some(BINARY)).await.unwrap();
                assert!(stream.recorder.is_none() && !stream.required, "{path}");
            }

            let r = test_recordings(true, false).await;
            let stream = prepare(
                &r,
                "/api/v1/namespaces/default/pods/pod/portforward",
                Some("ports=8080"),
                Some("v4.channel.k8s.io"),
            )
            .await
            .unwrap();
            assert!(stream.recorder.is_none() && !stream.required);
        }

        /// Required: an exec stream is offered to the cluster on recordable
        /// subprotocols only, and has a recording it may not go on without. A
        /// client that offers none of them, or no subprotocol header, is refused
        /// before the recording starts: no recording of the command is left. Not
        /// required, the cluster is offered what the client offers, and a stream
        /// with no subprotocol header goes on (some clients offer none).
        #[tokio::test]
        async fn a_recorded_stream_is_offered_recordable_subprotocols_only_and_refused_without_one()
        {
            let query = Some("command=sh");

            let r = test_recordings(true, false).await;
            let stream = prepare(&r, EXEC, query, Some(&format!("chat, {BINARY}, {BASE64}")))
                .await
                .unwrap();
            assert_eq!(stream.protocols, [BINARY, BASE64]);
            assert!(stream.recorder.is_some() && stream.required);
            assert!(entries_under(&r.root) > 0, "the stream is recorded");

            for offer in [Some("chat, v5.channel.k8s.io.example"), Some(""), None] {
                let r = test_recordings(true, false).await;
                assert!(
                    matches!(
                        prepare(&r, EXEC, query, offer).await,
                        Err(WarpgateError::SessionNotRecorded)
                    ),
                    "{offer:?}"
                );
                assert_eq!(entries_under(&r.root), 0, "no recording: {offer:?}");
            }

            let r = test_recordings(false, false).await;
            let stream = prepare(&r, EXEC, query, Some(&format!("chat, {BINARY}")))
                .await
                .unwrap();
            assert_eq!(stream.protocols, ["chat", BINARY]);
            assert!(stream.recorder.is_some() && !stream.required);
            let stream = prepare(&r, EXEC, query, None).await.unwrap();
            assert!(stream.protocols.is_empty() && stream.recorder.is_some());
        }

        #[test]
        fn only_the_channel_subprotocols_are_recordable() {
            for protocol in [
                "channel.k8s.io",
                "v2.channel.k8s.io",
                "v3.channel.k8s.io",
                "v4.channel.k8s.io",
                "v5.channel.k8s.io",
                "base64.channel.k8s.io",
                "v4.base64.channel.k8s.io",
            ] {
                assert!(is_recordable_subprotocol(Some(protocol)), "{protocol}");
            }
            for protocol in [
                Some("portforward.k8s.io"),
                Some("chat"),
                Some("x.v4.channel.k8s.io"),
                Some(""),
                None,
            ] {
                assert!(!is_recordable_subprotocol(protocol), "{protocol:?}");
            }
            let offered = vec![
                "base64.channel.k8s.io".to_owned(),
                "v5.channel.k8s.io".to_owned(),
                "chat".to_owned(),
            ];
            assert_eq!(
                cluster_subprotocols(offered.clone(), true),
                ["base64.channel.k8s.io", "v5.channel.k8s.io"]
            );
            assert_eq!(cluster_subprotocols(offered.clone(), false), offered);
            assert!(cluster_subprotocols(vec!["chat".to_owned()], true).is_empty());
        }

        fn exec() -> SessionRecordingMetadata {
            SessionRecordingMetadata::Exec {
                namespace: "default".into(),
                pod: "pod".into(),
                container: None,
                command: vec!["sh".into()],
            }
        }

        /// An exec stream whose recording file cannot be written (a full disk):
        /// required, its first write is waited for and the stream is refused before
        /// it opens, logged and counted once; otherwise it opens, unchecked.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn an_exec_stream_that_cannot_be_recorded_is_refused_at_start_when_required() {
            for required in [true, false] {
                let r = test_recordings(required, false).await;
                let started = r
                    .recordings
                    .start_for::<warpgate_core::recordings::TerminalRecorder, _>(
                        &owner(),
                        &r.id,
                        exec(),
                    )
                    .await;
                r.fail();
                let checked = checked_stream_recording(&r.recordings, started).await;
                if required {
                    assert!(
                        matches!(checked, Err(WarpgateError::SessionNotRecorded)),
                        "refused at start"
                    );
                    r.assert_one_failure_line("write", true);
                } else {
                    assert!(
                        matches!(checked, Ok(Some(_))),
                        "not checked when not required"
                    );
                }
            }
        }

        fn frame_recorder(
            sender: FrameSender,
            recorder_tx: Option<FrameQueue>,
            required: bool,
            framing: ChannelFraming,
        ) -> FrameRecorder {
            FrameRecorder {
                sender,
                recorder_tx,
                recording_failed: CancellationToken::new(),
                required,
                framing,
                unrecorded: AtomicU64::new(0),
                client_output: AtomicU64::new(0),
            }
        }

        /// One direction of a stream, as the handler pumps it: `frames` go through
        /// [`FrameRecorder::record`] and on. Returns the pump's result, the frames
        /// passed on, and the frames handed to the recorder.
        async fn pump(
            sender: FrameSender,
            frames: Vec<tungstenite::Message>,
            required: bool,
            framing: ChannelFraming,
        ) -> (anyhow::Result<()>, Vec<tungstenite::Message>, Vec<Vec<u8>>) {
            let (recorder_tx, mut recorder_rx) = FrameQueue::new();
            let (sink, passed_on) = futures::channel::mpsc::unbounded::<tungstenite::Message>();
            let recorder = Arc::new(frame_recorder(sender, Some(recorder_tx), required, framing));
            let (other_sink, _other) = futures::channel::mpsc::unbounded::<tungstenite::Message>();
            let (result, _) = pump_websockets(
                (
                    other_sink,
                    futures::stream::iter(frames.into_iter().map(Ok::<_, std::io::Error>)),
                ),
                (
                    sink,
                    futures::stream::pending::<Result<tungstenite::Message, std::io::Error>>(),
                ),
                move |msg| {
                    let recorder = recorder.clone();
                    async move {
                        recorder.record(&msg).await?;
                        anyhow::Ok(msg)
                    }
                },
                |msg| async move { anyhow::Ok(msg) },
            );
            let result = result.await;
            let passed_on = passed_on.collect().await;
            let mut recorded = Vec::new();
            while let Ok((frame, _)) = recorder_rx.try_recv() {
                recorded.push(frame);
            }
            (result, passed_on, recorded)
        }

        /// The items of a recording's data file under `dir`.
        #[cfg(target_os = "linux")]
        fn recorded_items(dir: &std::path::Path) -> Vec<serde_json::Value> {
            let mut items = Vec::new();
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    items.append(&mut recorded_items(&path));
                } else if path.file_name().is_some_and(|name| name == "data.ndjson") {
                    let data = std::fs::read_to_string(&path).unwrap();
                    items.extend(
                        data.lines()
                            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                            .filter(|item| item["stream"] != serde_json::Value::Null),
                    );
                }
            }
            items
        }

        /// The cluster sends a command's whole output, how it ended, and closes,
        /// while the user has read nothing. The user's pings and input before
        /// every frame read then cost none of it, and the recording has it all.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn a_slow_user_who_sends_gets_the_whole_output_and_the_exit_status() {
            use std::time::Duration;

            use base64::Engine;
            use base64::engine::general_purpose::STANDARD as BASE64;
            use futures::SinkExt;
            use tokio_tungstenite::WebSocketStream;
            use tokio_tungstenite::tungstenite::Message;
            use tokio_tungstenite::tungstenite::protocol::Role;

            const FRAMES: u32 = 3000;
            const STATUS: &[u8] = b"\x03{\"status\":\"Failure\",\"reason\":\"NonZeroExitCode\"}";
            let output = |i: u32| [b"\x01", i.to_le_bytes().repeat(256).as_slice()].concat();

            let r = test_recordings(true, false).await;
            let started = r
                .recordings
                .start_for::<warpgate_core::recordings::TerminalRecorder, _>(
                    &owner(),
                    &r.id,
                    exec(),
                )
                .await;
            let recorder = checked_stream_recording(&r.recordings, started)
                .await
                .unwrap()
                .unwrap();
            let (recorder_tx, recorder_rx) = FrameQueue::new();
            let failed = CancellationToken::new();
            let recording = tokio::spawn(run_websocket_recording(
                recorder,
                None,
                Box::new(Budget::new(usize::MAX).share()),
                recorder_rx,
                failed.clone(),
            ));

            let (user, user_side) = tokio::io::duplex(1024);
            let (cluster, cluster_side) = tokio::io::duplex(1024);
            let mut user = WebSocketStream::from_raw_socket(user, Role::Client, None).await;
            let user_side = WebSocketStream::from_raw_socket(user_side, Role::Server, None).await;
            let mut cluster = WebSocketStream::from_raw_socket(cluster, Role::Server, None).await;
            let cluster_side =
                WebSocketStream::from_raw_socket(cluster_side, Role::Client, None).await;
            let relay = tokio::spawn(relay_stream(
                user_side,
                cluster_side,
                Some(recorder_tx),
                failed,
                CancellationToken::new(),
                true,
                ChannelFraming::Binary,
            ));

            tokio::time::timeout(Duration::from_secs(30), async {
                for i in 0..FRAMES {
                    let frame = Message::Binary(output(i).into());
                    cluster.send(frame).await.unwrap();
                }
                cluster.send(Message::Binary(STATUS.into())).await.unwrap();
                cluster.send(Message::Close(None)).await.unwrap();
                while let Some(Ok(_)) = cluster.next().await {}
                drop(cluster);

                let mut got = Vec::new();
                loop {
                    user.send(Message::Ping(Vec::new().into())).await.unwrap();
                    let input = Message::Binary(b"\x00y".to_vec().into());
                    user.send(input).await.unwrap();
                    let message = loop {
                        match user.next().await {
                            Some(Ok(Message::Pong(_))) => {}
                            message => break message,
                        }
                    };
                    match message {
                        Some(Ok(Message::Binary(data))) => got.push(data),
                        Some(Ok(Message::Close(None))) => break,
                        end => panic!("{end:?} after {} frames", got.len()),
                    }
                }
                assert_eq!(got.pop().unwrap(), STATUS);
                assert_eq!(got.len(), FRAMES as usize);
                assert!((0..).zip(&got).all(|(i, frame)| *frame == output(i)));
                while let Some(Ok(_)) = user.next().await {}
                relay.await.unwrap().unwrap();
                recording.await.unwrap();
            })
            .await
            .unwrap();

            let from_cluster = || {
                let mut items = recorded_items(&r.root);
                items.retain(|item| item["stream"] != "Input");
                items
            };
            for _ in 0..1000 {
                if from_cluster().len() > FRAMES as usize {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let recorded = from_cluster();
            assert_eq!(recorded.len(), FRAMES as usize + 1);
            for (i, item) in (0..FRAMES).zip(&recorded) {
                assert_eq!(item["data"], BASE64.encode(&output(i)[1..]));
            }
            let status = &recorded.last().unwrap()["data"];
            assert_eq!(*status, BASE64.encode(&STATUS[1..]));
        }

        /// Ping and pong frames carry no stream data: they pass, unrecorded,
        /// between recorded frames, whether or not the recording is required.
        #[tokio::test]
        async fn control_frames_pass_unrecorded_when_recording_is_required() {
            let frames = vec![
                tungstenite::Message::Binary(b"\x00ls\n".to_vec().into()),
                tungstenite::Message::Ping(Vec::new().into()),
                tungstenite::Message::Pong(Vec::new().into()),
                tungstenite::Message::Binary(b"\x00file\n".to_vec().into()),
            ];
            let base64_frames = vec![
                // "0" then base64 of "ls\n", and of "file\n"
                tungstenite::Message::Text("0bHMK".into()),
                tungstenite::Message::Ping(Vec::new().into()),
                tungstenite::Message::Pong(Vec::new().into()),
                tungstenite::Message::Binary(b"0ZmlsZQo=".to_vec().into()),
            ];
            for required in [true, false] {
                for (framing, frames) in [
                    (ChannelFraming::Base64, &base64_frames),
                    (ChannelFraming::Binary, &frames),
                ] {
                    let (result, passed_on, recorded) =
                        pump(FrameSender::Client, frames.clone(), required, framing).await;
                    result.unwrap();
                    assert_eq!(&passed_on, frames);
                    assert_eq!(recorded, [b"\x00ls\n".to_vec(), b"\x00file\n".to_vec()]);
                }
            }
        }

        /// The frames that wait for a slow recorder are limited by their bytes, and
        /// one that is larger than the limit waits for an empty queue.
        #[tokio::test]
        async fn waiting_frames_are_limited_by_bytes() {
            const MIB: usize = 1024 * 1024;
            let wait = std::time::Duration::from_millis(100);
            let (queue, mut rx) = FrameQueue::new();
            let limit = FRAME_QUEUE_BYTES as usize / MIB;
            for _ in 0..limit {
                assert!(queue.push(vec![0; MIB]).await);
            }
            let one_more = tokio::time::timeout(wait, queue.push(vec![0; 1])).await;
            assert!(one_more.is_err(), "the queue is full");

            drop(rx.recv().await);
            assert!(queue.push(vec![0; MIB]).await);

            let large = tokio::spawn({
                let queue = queue.clone();
                async move { queue.push(vec![0; (limit + 1) * MIB]).await }
            });
            for _ in 0..limit {
                assert!(!large.is_finished());
                drop(rx.recv().await);
            }
            assert!(large.await.unwrap());
        }

        /// A recorder that has stopped takes no more frames. A frame it did not
        /// take is refused when the recording is required, and passes otherwise.
        #[tokio::test]
        async fn a_frame_a_stopped_recorder_did_not_take_is_refused_when_required() {
            let frame = tungstenite::Message::Binary(b"\x00ls\n".to_vec().into());
            for required in [true, false] {
                let (recorder_tx, recorder_rx) = FrameQueue::new();
                drop(recorder_rx);
                let passed = frame_recorder(
                    FrameSender::Client,
                    Some(recorder_tx),
                    required,
                    ChannelFraming::Binary,
                )
                .record(&frame)
                .await;
                assert_eq!(passed.is_err(), required);
            }
        }

        /// A frame the recording cannot hold (one on a channel it does not know, or
        /// one that is not base64 on a base64 subprotocol) ends a stream whose
        /// recording is required, before the frame is passed on. Not required, it
        /// passes, unrecorded. Frames the recording can read are recorded and passed
        /// on either way.
        #[tokio::test]
        async fn a_frame_the_recording_cannot_hold_ends_a_stream_whose_recording_is_required() {
            let next = tungstenite::Message::Binary(b"\x00file\n".to_vec().into());
            let base64_next = tungstenite::Message::Binary(b"0ZmlsZQo=".to_vec().into());
            for (framing, readable, unreadable, next) in [
                (
                    ChannelFraming::Binary,
                    // The cluster takes a text frame for a binary one
                    tungstenite::Message::Text("\x00ls\n".into()),
                    tungstenite::Message::Binary(b"\x05id\n".to_vec().into()),
                    next.clone(),
                ),
                (
                    ChannelFraming::BinaryV5,
                    tungstenite::Message::Binary(b"\x00ls\n".to_vec().into()),
                    tungstenite::Message::Binary(b"\xffid\n".to_vec().into()),
                    next,
                ),
                (
                    ChannelFraming::Base64,
                    // "0" then base64 of "ls\n"
                    tungstenite::Message::Text("0bHMK".into()),
                    tungstenite::Message::Text("0%%%".into()),
                    base64_next.clone(),
                ),
                (
                    ChannelFraming::Base64,
                    // A binary frame is decoded the same way
                    tungstenite::Message::Binary(b"0bHMK".to_vec().into()),
                    tungstenite::Message::Binary(b"0%%%".to_vec().into()),
                    base64_next,
                ),
            ] {
                let readable_frame = b"\x00ls\n".to_vec();
                let frames = vec![readable.clone(), unreadable.clone(), next.clone()];

                let (result, passed_on, recorded) =
                    pump(FrameSender::Client, frames.clone(), true, framing).await;
                let error = format!("{:#}", result.expect_err("the stream ends"));
                assert!(
                    error.contains("Closing the Kubernetes stream: a frame cannot be recorded ("),
                    "{error}"
                );
                assert!(
                    !passed_on.contains(&unreadable) && !passed_on.contains(&next),
                    "neither the frame nor anything after it is passed on: {passed_on:?}"
                );
                assert_eq!(recorded, [readable_frame.clone()]);

                let (result, passed_on, recorded) =
                    pump(FrameSender::Client, frames.clone(), false, framing).await;
                result.unwrap();
                assert_eq!(passed_on, frames);
                assert_eq!(recorded, [readable_frame, b"\x00file\n".to_vec()]);
            }
        }

        /// Each side's own channels, and the v5 message that ends a channel's
        /// input, pass whether or not the recording is required, and are recorded as
        /// they came. An empty frame on the other side's channel passes too.
        #[tokio::test]
        async fn each_side_s_own_channels_are_recorded_as_they_came() {
            let binary = |frame: &[u8]| tungstenite::Message::Binary(frame.to_vec().into());
            let size = b"\x04{\"Width\":80,\"Height\":24}";
            for required in [true, false] {
                let frames = vec![
                    binary(b"\x00ls\n"),
                    binary(size),
                    binary(b"\x01"),
                    binary(&[255, 0]),
                ];
                let (result, passed_on, recorded) = pump(
                    FrameSender::Client,
                    frames.clone(),
                    required,
                    ChannelFraming::BinaryV5,
                )
                .await;
                result.unwrap();
                assert_eq!(passed_on, frames);
                assert_eq!(recorded, [b"\x00ls\n".to_vec(), size.to_vec()]);

                let frames = vec![
                    binary(b"\x01out"),
                    binary(b"\x02err"),
                    binary(b"\x00"),
                    binary(b"\x03{}"),
                ];
                let (result, passed_on, recorded) = pump(
                    FrameSender::Cluster,
                    frames.clone(),
                    required,
                    ChannelFraming::BinaryV5,
                )
                .await;
                result.unwrap();
                assert_eq!(passed_on, frames);
                assert_eq!(
                    recorded,
                    [b"\x01out".to_vec(), b"\x02err".to_vec(), b"\x03{}".to_vec()]
                );
            }
        }

        /// What one side sends on a channel of the other is never recorded as the
        /// other's: required, it ends the stream before it is passed on; otherwise
        /// it passes and is logged, the client's recorded as its input and the
        /// cluster's not at all.
        #[tokio::test]
        async fn a_frame_on_the_other_side_s_channel_is_not_recorded_as_that_side_s() {
            warpgate_core::recordings::test_support::log_events();
            // Channel, then "marker" in the framing
            let binary = |channel: u8| [&[channel][..], b"marker"].concat();
            let base64 = |channel: u8| [&[b'0' + channel][..], b"bWFya2Vy"].concat();
            for framing in [
                ChannelFraming::Binary,
                ChannelFraming::BinaryV5,
                ChannelFraming::Base64,
            ] {
                let encode = |channel| {
                    tungstenite::Message::Binary(
                        if framing == ChannelFraming::Base64 {
                            base64(channel)
                        } else {
                            binary(channel)
                        }
                        .into(),
                    )
                };
                for channel in 1..=3 {
                    let frames = vec![encode(channel)];
                    let (result, passed_on, recorded) =
                        pump(FrameSender::Client, frames.clone(), true, framing).await;
                    let error = format!("{:#}", result.expect_err("the stream ends"));
                    assert!(
                        error.contains("(the client sent it on an output channel)"),
                        "{error}"
                    );
                    assert!(passed_on.is_empty() && recorded.is_empty());

                    let capture = warpgate_common_http::test_log::capture();
                    let (result, passed_on, recorded) =
                        pump(FrameSender::Client, frames.clone(), false, framing).await;
                    let text = capture.text();
                    result.unwrap();
                    assert_eq!(passed_on, frames);
                    assert_eq!(recorded, [b"\x00marker".to_vec()]);
                    assert!(text.contains("is recorded as its input"), "{text}");
                    assert!(!text.contains("marker"), "{text}");
                }

                // On channel 4 a readable size, so that only its sender is wrong
                let size = if framing == ChannelFraming::Base64 {
                    b"4eyJXaWR0aCI6ODAsIkhlaWdodCI6MjR9".to_vec()
                } else {
                    b"\x04{\"Width\":80,\"Height\":24}".to_vec()
                };
                for frame in [encode(0), tungstenite::Message::Binary(size.into())] {
                    let frames = vec![frame];
                    let (result, passed_on, recorded) =
                        pump(FrameSender::Cluster, frames.clone(), true, framing).await;
                    let error = format!("{:#}", result.expect_err("the stream ends"));
                    assert!(
                        error.contains("(the cluster sent it on a channel of the client)"),
                        "{error}"
                    );
                    assert!(passed_on.is_empty() && recorded.is_empty());

                    let capture = warpgate_common_http::test_log::capture();
                    let (result, passed_on, recorded) =
                        pump(FrameSender::Cluster, frames.clone(), false, framing).await;
                    let text = capture.text();
                    result.unwrap();
                    assert_eq!(passed_on, frames);
                    assert!(recorded.is_empty(), "{recorded:?}");
                    assert!(text.contains("is not in its recording"), "{text}");
                }
            }
        }

        /// A port-forward's channels are its ports' data and errors, in both
        /// directions: it has no recording, so none of them is refused or logged.
        #[tokio::test]
        async fn a_port_forward_s_channels_pass_when_recording_is_required() {
            let r = test_recordings(true, false).await;
            let path = "/api/v1/namespaces/default/pods/pod/portforward";
            let stream = prepare(&r, path, Some("ports=80"), Some(BINARY))
                .await
                .unwrap();
            assert!(stream.recorder.is_none() && !stream.required);

            let capture = warpgate_common_http::test_log::capture();
            for sender in [FrameSender::Client, FrameSender::Cluster] {
                let recorder =
                    frame_recorder(sender, None, stream.required, ChannelFraming::Binary);
                for channel in 0..=5 {
                    let frame = tungstenite::Message::Binary(vec![channel, b'x'].into());
                    recorder.record(&frame).await.unwrap();
                }
            }
            assert_eq!(capture.text(), "");
        }

        /// Not required, a frame the recording cannot hold is logged, without
        /// what it holds, and a flood of them in a few lines that end with the
        /// total. A stream that is not recorded logs none.
        #[tokio::test]
        async fn unrecorded_frames_are_logged_without_their_contents() {
            // `capture` needs a global subscriber that wants every event.
            warpgate_core::recordings::test_support::log_events();
            let frame = tungstenite::Message::Text("0marker%".into());
            let log = |recorder_tx, frames: usize| {
                let frame = &frame;
                async move {
                    let capture = warpgate_common_http::test_log::capture();
                    let recorder = frame_recorder(
                        FrameSender::Client,
                        recorder_tx,
                        false,
                        ChannelFraming::Base64,
                    );
                    for _ in 0..frames {
                        recorder.record(frame).await.unwrap();
                    }
                    drop(recorder);
                    capture.text()
                }
            };
            let (recorder_tx, _recorder_rx) = FrameQueue::new();

            let text = log(Some(recorder_tx.clone()), 1).await;
            assert_eq!(text.matches("message=").count(), 1, "{text}");
            assert!(text.contains("not in its recording"), "{text}");
            assert!(text.contains("reason=\"not base64\""), "{text}");
            assert!(!text.contains("marker"), "{text}");

            // 1, 2, 4 .. 512, then the total
            let text = log(Some(recorder_tx), 1000).await;
            assert_eq!(text.matches("message=").count(), 11, "{text}");
            assert!(text.contains("count=1000 "), "{text}");
            assert!(!text.contains("marker"), "{text}");

            assert_eq!(log(None, 3).await, "");
        }
    }

    /// An API request's record is written before the request is sent.
    #[cfg(target_os = "linux")]
    mod api_request_record {
        use std::collections::HashMap;
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::time::Duration;

        use sea_orm::EntityTrait;
        use tokio::sync::mpsc;
        use warpgate_common::WarpgateError;
        use warpgate_db_entities::Recording;

        use super::super::{ApiRequestRecord, record_answer, record_then_send};
        use crate::correlator::SessionApiRecording;
        use crate::recording::tests::{TestRecordings, owner, test_recordings};

        /// A stand-in for the cluster: answers every request with an empty 200,
        /// and reports, for each request, what was in the recordings under `root`
        /// at the moment the request arrived.
        async fn cluster(root: PathBuf) -> (String, mpsc::UnboundedReceiver<String>) {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            fn recorded(dir: &std::path::Path) -> String {
                let mut found = String::new();
                for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        found += &recorded(&path);
                    } else if path.file_name().is_some_and(|name| name == "data.ndjson") {
                        found += &std::fs::read_to_string(&path).unwrap_or_default();
                    }
                }
                found
            }

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/api/v1/pods", listener.local_addr().unwrap());
            let (arrived_tx, arrived_rx) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let mut request = Vec::new();
                    let mut buffer = [0; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buffer).await {
                            Ok(n) if n > 0 => request.extend_from_slice(&buffer[..n]),
                            _ => break,
                        }
                    }
                    let _ = arrived_tx.send(recorded(&root));
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                }
            });
            (url, arrived_rx)
        }

        /// Sends a DELETE through `record_then_send`, as the request handler does.
        /// Returns the status, what the recording held each time a request reached
        /// the cluster, and the session's API recording.
        async fn send(
            r: &TestRecordings,
            required: bool,
            fail: bool,
        ) -> (Result<u16, WarpgateError>, Vec<String>, SessionApiRecording) {
            let (url, mut arrived) = cluster(r.root.clone()).await;
            let api = SessionApiRecording::default();
            let recorder: Arc<_> = api
                .recorder(&owner(), &r.id, &r.recordings)
                .await
                .unwrap()
                .expect("recording started");
            if fail {
                r.fail();
            }
            let sent = record_then_send(
                &api,
                Some(recorder),
                required,
                &ApiRequestRecord {
                    method: "DELETE",
                    url: &url,
                    headers: &HashMap::new(),
                    body: b"",
                },
                async { reqwest::Client::new().delete(&url).send().await },
            )
            .await
            .map(|(_, response)| response.unwrap().status().as_u16());
            // Whatever reached the cluster has arrived by the time the send has
            // returned its response, or, refused, was never sent.
            let mut seen = Vec::new();
            while let Ok(recorded) = arrived.try_recv() {
                seen.push(recorded);
            }
            (sent, seen, api)
        }

        /// Required: an API request's record is in its recording before the
        /// request reaches the cluster: the request with no response yet.
        #[tokio::test]
        async fn an_api_request_is_recorded_before_it_is_sent_when_required() {
            let r = test_recordings(true, false).await;
            let (sent, seen, _api) = send(&r, true, false).await;
            assert_eq!(sent.unwrap(), 200);
            assert_eq!(seen.len(), 1, "the request was sent once");
            let lines: Vec<serde_json::Value> = seen[0]
                .lines()
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0]["request_method"], "DELETE");
            assert!(
                lines[0]["request_path"]
                    .as_str()
                    .unwrap()
                    .ends_with("/api/v1/pods")
            );
            assert!(lines[0]["response_status"].is_null());
        }

        /// An API request whose record cannot be written: required, it is refused
        /// and never sent, the failure is logged and counted once, and the
        /// session's next request is refused too; otherwise it is sent, and the
        /// failure shows at a later write of the same recording.
        #[tokio::test]
        async fn an_api_request_whose_record_fails_is_not_sent_when_required() {
            for required in [true, false] {
                let r = test_recordings(required, false).await;
                let (sent, seen, api) = send(&r, required, true).await;
                if required {
                    assert!(
                        matches!(sent, Err(WarpgateError::SessionRecordingFailed)),
                        "refused: {sent:?}"
                    );
                    assert!(seen.is_empty(), "nothing reached the cluster: {seen:?}");
                    r.assert_one_failure_line("write", true);
                    assert!(matches!(
                        api.recorder(&owner(), &r.id, &r.recordings).await,
                        Err(WarpgateError::SessionRecordingFailed)
                    ));
                } else {
                    assert_eq!(sent.unwrap(), 200);
                    assert_eq!(seen.len(), 1, "the request was sent once");
                    let recorder = api
                        .recorder(&owner(), &r.id, &r.recordings)
                        .await
                        .unwrap()
                        .expect("the session goes on");
                    for _ in 0..1000 {
                        if r.recordings.failed_recordings() > 0 {
                            break;
                        }
                        let _recorded = api
                            .record(recorder.clone(), false, async |recorder| {
                                recorder
                                    .record_request("GET", "/api/v1/pods", HashMap::new(), b"")
                                    .await
                                    .map(|_| ())
                            })
                            .await;
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    r.assert_one_failure_line("write", false);
                }
            }
        }

        /// The recording's index entries, once it has ended, and its data file.
        async fn ended_recording(r: &TestRecordings) -> (Vec<serde_json::Value>, String) {
            fn file(dir: &std::path::Path, wanted: &str) -> Option<String> {
                std::fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
                    let path = entry.path();
                    if path.is_dir() {
                        return file(&path, wanted);
                    }
                    (entry.file_name() == wanted).then(|| std::fs::read_to_string(&path).unwrap())
                })
            }

            for _ in 0..1000 {
                let recording = Recording::Entity::find().one(&r.db).await.unwrap();
                if recording.unwrap().ended.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let index = file(&r.root, "index.ndjson").unwrap();
            let entries = index
                .lines()
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            (entries, file(&r.root, "data.ndjson").unwrap())
        }

        /// The data line an index entry selects.
        fn selected(entry: &serde_json::Value, data: &str) -> serde_json::Value {
            let offset = usize::try_from(entry["offset"].as_u64().unwrap()).unwrap();
            let length = usize::try_from(entry["length"].as_u64().unwrap()).unwrap();
            serde_json::from_str(&data[offset..offset + length]).unwrap()
        }

        /// Sends one request that is answered, and then one to a listener that never
        /// answers, which is dropped: the index has one entry for each, the second
        /// without a status, and each selects its request's line.
        #[tokio::test]
        async fn a_request_without_an_answer_is_listed_once_it_has_ended() {
            for required in [true, false] {
                let r = test_recordings(required, false).await;
                let api = SessionApiRecording::default();
                let recorder = api
                    .recorder(&owner(), &r.id, &r.recordings)
                    .await
                    .unwrap()
                    .expect("recording started");
                let headers = HashMap::new();
                let request = |url| ApiRequestRecord {
                    method: "DELETE",
                    url,
                    headers: &headers,
                    body: b"",
                };

                let answered = request("https://cluster/answered");
                let (unanswered, ()) =
                    record_then_send(&api, Some(recorder.clone()), required, &answered, async {})
                        .await
                        .unwrap();
                record_answer(&api, unanswered.unwrap(), required, &answered, 200, b"{}").await;

                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}/hangs", listener.local_addr().unwrap());
                let record = request(&url);
                let sent = record_then_send(&api, Some(recorder), required, &record, async {
                    reqwest::Client::new().delete(&url).send().await
                });
                tokio::select! {
                    _ = sent => panic!("the listener does not answer"),
                    connection = listener.accept() => drop(connection.unwrap()),
                }
                drop(api);

                let (entries, data) = ended_recording(&r).await;
                assert_eq!(entries.len(), 2, "{entries:?}");
                assert_eq!(data.lines().filter(|line| !line.is_empty()).count(), 3);
                for (entry, path, status) in [
                    (&entries[0], "https://cluster/answered", 200.into()),
                    (&entries[1], url.as_str(), serde_json::Value::Null),
                ] {
                    assert_eq!(entry["request_path"], path);
                    assert_eq!(entry["response_status"], status);
                    let line = selected(entry, &data);
                    for field in [
                        "timestamp",
                        "request_method",
                        "request_path",
                        "response_status",
                    ] {
                        assert_eq!(line[field], entry[field], "{field}");
                    }
                }
            }
        }
    }
}
