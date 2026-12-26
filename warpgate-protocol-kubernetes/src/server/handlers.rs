use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use base64::Engine;
use futures::{StreamExt, TryStreamExt};
use poem::web::Data;
use poem::web::websocket::{WebSocket, WebSocketStream};
use poem::{Body, IntoResponse, Request, Response, handler};
use reqwest_websocket::Upgrade;
use serde::Deserialize;
use tokio::sync::{Mutex, mpsc};
use tokio_tungstenite::tungstenite;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, warn};
use url::Url;
use warpgate_common::helpers::logging::variant_name;
use warpgate_common::helpers::websocket::pump_websocket;
use warpgate_common::http_headers::ForwardFilter;
use warpgate_common::{
    KubernetesImpersonation, TargetKubernetesOptions, TargetSessionId, WarpgateError,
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
use warpgate_core::{Services, WarpgateServerHandle};

use crate::audit::{
    PendingRun, StreamOperation, classify_node_run, classify_pod_write, classify_stream,
};
use crate::correlator::{
    KubernetesTargetSession, RequestCorrelator, SessionApiRecording, SessionTarget,
    correlated_authorization,
};
use crate::recording::{
    KubernetesRecorder, SessionRecordingMetadata, decode_response_body_for_recording,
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
    let (pending_run, sent) = record_then_send(
        session.api_recording(),
        recorder.clone(),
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
    .await??;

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

    if let Some(recorder) = recorder {
        // A failure is logged and counted by `record`, and refuses the session's
        // later requests when required; this response still goes out
        let _response_recorded = session
            .api_recording()
            .record(recorder, required, async |recorder| {
                let body_for_recording = decode_response_body_for_recording(
                    response_headers.get(http::header::CONTENT_ENCODING),
                    &body_for_recording,
                    MAX_BUFFERED_RESPONSE_BYTES,
                );
                recorder
                    .record_response(
                        method,
                        full_url.as_ref(),
                        redacted_headers,
                        &body_bytes,
                        status.as_u16(),
                        &body_for_recording,
                    )
                    .await
            })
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
async fn record_then_send<T>(
    api: &SessionApiRecording,
    recorder: Option<Arc<KubernetesRecorder>>,
    required: bool,
    record: &ApiRequestRecord<'_>,
    send: impl Future<Output = T>,
) -> Result<T, WarpgateError> {
    if let Some(recorder) = recorder {
        api.record(recorder, required, async |recorder| {
            recorder
                .record_request(
                    record.method,
                    record.url,
                    record.headers.clone(),
                    record.body,
                )
                .await
        })
        .await?;
    }
    Ok(send.await)
}

/// Records an exec / attach stream. On a failed write the recording is reported
/// once and stops; when unrecorded sessions are refused, `recording_failed` is
/// cancelled, which ends the stream.
async fn run_websocket_recording(
    recorder: TerminalRecorder,
    mut rx: mpsc::Receiver<Vec<u8>>,
    recording_failed: CancellationToken,
) {
    while let Some(data) = rx.recv().await {
        if data.is_empty() {
            continue;
        }
        #[allow(clippy::indexing_slicing, reason = "length checked")]
        let msg_type = data[0];
        #[allow(clippy::indexing_slicing, reason = "length checked")]
        let data = data[1..].to_vec();

        let result = match msg_type {
            // stdin, stdout, stderr
            0..=2 => {
                recorder
                    .write(
                        TerminalRecordingStreamId::from_usual_fd_number(msg_type)
                            .unwrap_or_default(),
                        &data,
                    )
                    .await
            }
            4 => {
                #[derive(Deserialize)]
                struct ResizeData {
                    #[serde(rename = "Width")]
                    width: u32,
                    #[serde(rename = "Height")]
                    height: u32,
                }
                if let Ok(resize_data) = serde_json::from_slice::<ResizeData>(&data) {
                    recorder
                        .write_pty_resize(resize_data.width, resize_data.height)
                        .await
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

/// The subprotocols whose frames [`channel_frame`] can read for the recording: a
/// channel byte then that channel's data, in a binary frame, or in the base64
/// ones a digit then the encoded data, in a text or a binary frame.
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

/// Hands a frame of an exec / attach stream to its recorder, before the frame is
/// passed on; both directions of the stream go through here. A data frame
/// [`channel_frame`] cannot read (a text frame on a binary subprotocol, or one
/// that is not base64 on a base64 one) cannot be recorded faithfully: with
/// `recording_required` it is an error, which ends the stream before the frame is
/// passed on; otherwise it passes unrecorded. A frame whose recorder has stopped is
/// treated the same way. Ping, pong and close frames carry no stream data and pass.
async fn record_stream_frame(
    recorder_tx: &mpsc::Sender<Vec<u8>>,
    recording_failed: &CancellationToken,
    recording_required: bool,
    base64_framing: bool,
    msg: &tungstenite::Message,
) -> anyhow::Result<()> {
    if recording_failed.is_cancelled() {
        return Err(WarpgateError::SessionRecordingFailed.into());
    }
    match channel_frame(msg, base64_framing) {
        Some(frame) => {
            if recorder_tx.send(frame).await.is_err() && recording_required {
                return Err(WarpgateError::SessionRecordingFailed.into());
            }
        }
        None if recording_required
            && matches!(
                msg,
                tungstenite::Message::Text(_) | tungstenite::Message::Binary(_)
            ) =>
        {
            bail!("Closing the Kubernetes stream: a frame cannot be recorded");
        }
        None => {}
    }
    Ok(())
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

    let (recorder_tx, recorder_rx) = mpsc::channel::<Vec<u8>>(1000);
    // Cancelled when the recording fails and unrecorded sessions are refused: the
    // stream then ends like a session close.
    let recording_failed = closed.child_token();
    if let Some(recorder) = recorder {
        tokio::spawn(run_websocket_recording(
            recorder,
            recorder_rx,
            recording_failed.clone(),
        ));
    }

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

    let base64_framing = selected_protocol
        .as_deref()
        .is_some_and(is_base64_subprotocol);

    // Poem requires a Sync callback; the socket is Send and consumed once.
    let client_socket = std::sync::Mutex::new(client_socket);

    let ws_handler_inner = move |socket: WebSocketStream| async move {
        let client_socket = client_socket
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _session_handle = handle;
        let (client_sink, client_source) = client_socket.split();
        let (server_sink, server_source) = socket.split();

        let server_to_client = {
            let recorder_tx = recorder_tx.clone();
            let recording_failed = recording_failed.clone();
            pump_websocket(server_source, client_sink, move |msg| {
                let recorder_tx = recorder_tx.clone();
                let recording_failed = recording_failed.clone();
                async move {
                    tracing::debug!("Server: {}, {} bytes", variant_name(&msg), msg.len());
                    record_stream_frame(
                        &recorder_tx,
                        &recording_failed,
                        recording_required,
                        base64_framing,
                        &msg,
                    )
                    .await?;
                    anyhow::Ok(msg)
                }
            })
        };

        let client_to_server = {
            let recording_failed = recording_failed.clone();
            pump_websocket(client_source, server_sink, move |msg| {
                let recorder_tx = recorder_tx.clone();
                let recording_failed = recording_failed.clone();
                async move {
                    tracing::debug!("Client: {}, {} bytes", variant_name(&msg), msg.len());
                    record_stream_frame(
                        &recorder_tx,
                        &recording_failed,
                        recording_required,
                        base64_framing,
                        &msg,
                    )
                    .await?;
                    anyhow::Ok(msg)
                }
            })
        };

        // Whichever direction ends first takes the stream down; the other is
        // dropped rather than left to fail writing into the closed socket. A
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
    };

    // poem drives the upgraded stream after this handler has returned, so the
    // request span is carried over explicitly; the database log layer keeps
    // only events that fall under a session span.
    let span = tracing::Span::current();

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

/// Connect before replying downstream so both sides use the selected protocol.
/// Audit a 101 before validation: the cluster has already started the stream.
async fn connect_upstream_websocket(
    request: reqwest::RequestBuilder,
    protocols: &[String],
    on_switching_protocols: impl FnOnce(),
) -> anyhow::Result<UpstreamWebsocket> {
    let response = KubernetesWebsocketRequest(request)
        .upgrade()
        .protocols(protocols.to_vec())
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

fn is_base64_subprotocol(protocol: &str) -> bool {
    protocol.ends_with("base64.channel.k8s.io")
}

/// A data frame as a channel byte and that channel's data. On a base64
/// subprotocol the cluster decodes a frame whether it came as text or as binary,
/// so both are decoded here: a binary one kept as it came would reach the
/// cluster as input and be skipped by the recorder.
fn channel_frame(msg: &tungstenite::Message, base64_framing: bool) -> Option<Vec<u8>> {
    let data: &[u8] = match msg {
        tungstenite::Message::Binary(data) => data,
        tungstenite::Message::Text(text) if base64_framing => text.as_bytes(),
        _ => return None,
    };
    if !base64_framing {
        return Some(data.to_vec());
    }
    let (channel, payload) = data.split_first()?;
    let mut frame = vec![channel.checked_sub(b'0')?];
    frame.extend(
        base64::engine::general_purpose::STANDARD
            .decode(payload)
            .ok()?,
    );
    Some(frame)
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
    fn base64_frames_are_recorded_as_channel_frames() {
        use tokio_tungstenite::tungstenite::Message;

        use super::channel_frame;

        // "foo\n\n" on stdin and "\n" on stdout, as the Kubernetes docs spell them.
        assert_eq!(
            channel_frame(&Message::text("0Zm9vCgo="), true).as_deref(),
            Some(&b"\x00foo\n\n"[..])
        );
        assert_eq!(
            channel_frame(&Message::text("1Cg=="), true).as_deref(),
            Some(&b"\x01\n"[..])
        );
        // The cluster decodes a binary frame on a base64 subprotocol too.
        assert_eq!(
            channel_frame(&Message::binary(b"0Zm9vCgo=".to_vec()), true).as_deref(),
            Some(&b"\x00foo\n\n"[..])
        );
        assert_eq!(
            channel_frame(&Message::binary(b"\x00ls\n".to_vec()), true),
            None
        );
        // On the others a binary frame is the channel frame itself.
        assert_eq!(
            channel_frame(&Message::binary(vec![1, b'x']), false).as_deref(),
            Some(&[1, b'x'][..])
        );
        // Text is only decoded when a base64 subprotocol was negotiated.
        assert_eq!(channel_frame(&Message::text("1Cg=="), false), None);
        // Malformed base64 frames are forwarded but not recorded.
        assert_eq!(channel_frame(&Message::text(""), true), None);
        assert_eq!(channel_frame(&Message::text("x!!"), true), None);
        assert_eq!(channel_frame(&Message::text("1%%%"), true), None);
        assert_eq!(channel_frame(&Message::Ping(vec![].into()), true), None);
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

    /// An exec / attach stream's recording, started before the stream opens.
    mod stream_recording {
        use std::time::Duration;

        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;
        use warpgate_common::WarpgateError;

        use super::super::{run_websocket_recording, start_stream_recording};
        use crate::recording::SessionRecordingMetadata;
        use crate::recording::tests::{TestRecordings, owner, test_recordings};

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
            let (tx, rx) = mpsc::channel(1000);
            let task = tokio::spawn(run_websocket_recording(
                recorder,
                rx,
                recording_failed.clone(),
            ));
            tx.send(b"\x01hello".to_vec()).await.unwrap();
            drop(tx);
            tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .unwrap()
                .unwrap();
            // "hello", base64 in the recording
            assert!(r.recorded("aGVsbG8=").await, "the frame was recorded");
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
                let (tx, rx) = mpsc::channel(1000);
                let task = tokio::spawn(run_websocket_recording(
                    recorder,
                    rx,
                    recording_failed.clone(),
                ));
                tx.send(b"\x00ls\n".to_vec()).await.unwrap();
                r.fail();
                for _ in 0..1000 {
                    if task.is_finished() {
                        break;
                    }
                    let _ = tx.send(b"\x01output".to_vec()).await;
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
        use futures::StreamExt;
        use tokio::sync::mpsc;
        use tokio_tungstenite::tungstenite;
        use tokio_util::sync::CancellationToken;
        use warpgate_common::WarpgateError;
        use warpgate_common::helpers::websocket::pump_websocket;

        use super::super::{
            StreamRecording, checked_stream_recording, cluster_subprotocols,
            is_recordable_subprotocol, prepare_stream_recording, record_stream_frame,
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

        /// One direction of a stream, as the handler pumps it: `frames` go through
        /// [`record_stream_frame`] and on. Returns the pump's result, the frames
        /// passed on, and the frames handed to the recorder.
        async fn pump(
            frames: Vec<tungstenite::Message>,
            recording_required: bool,
            base64_framing: bool,
        ) -> (anyhow::Result<()>, Vec<tungstenite::Message>, Vec<Vec<u8>>) {
            let (recorder_tx, mut recorder_rx) = mpsc::channel(1000);
            let (sink, passed_on) = futures::channel::mpsc::unbounded::<tungstenite::Message>();
            let recording_failed = CancellationToken::new();
            let result = pump_websocket(
                futures::stream::iter(frames.into_iter().map(Ok::<_, std::io::Error>)),
                sink,
                move |msg| {
                    let recorder_tx = recorder_tx.clone();
                    let recording_failed = recording_failed.clone();
                    async move {
                        record_stream_frame(
                            &recorder_tx,
                            &recording_failed,
                            recording_required,
                            base64_framing,
                            &msg,
                        )
                        .await?;
                        anyhow::Ok(msg)
                    }
                },
            )
            .await;
            let passed_on = passed_on.collect().await;
            let mut recorded = Vec::new();
            while let Ok(frame) = recorder_rx.try_recv() {
                recorded.push(frame);
            }
            (result, passed_on, recorded)
        }

        /// Ping and pong frames carry no stream data: they pass, unrecorded,
        /// between recorded frames, whether or not the recording is required.
        #[tokio::test]
        async fn control_frames_pass_unrecorded_when_recording_is_required() {
            let frames = vec![
                tungstenite::Message::Binary(b"\x00ls\n".to_vec().into()),
                tungstenite::Message::Ping(Vec::new().into()),
                tungstenite::Message::Pong(Vec::new().into()),
                tungstenite::Message::Binary(b"\x01file\n".to_vec().into()),
            ];
            let base64_frames = vec![
                // "0" then base64 of "ls\n", "1" then base64 of "file\n"
                tungstenite::Message::Text("0bHMK".into()),
                tungstenite::Message::Ping(Vec::new().into()),
                tungstenite::Message::Pong(Vec::new().into()),
                tungstenite::Message::Binary(b"1ZmlsZQo=".to_vec().into()),
            ];
            for required in [true, false] {
                for (base64_framing, frames) in [(true, &base64_frames), (false, &frames)] {
                    let (result, passed_on, recorded) =
                        pump(frames.clone(), required, base64_framing).await;
                    result.unwrap();
                    assert_eq!(&passed_on, frames);
                    assert_eq!(recorded, [b"\x00ls\n".to_vec(), b"\x01file\n".to_vec()]);
                }
            }
        }

        /// A recorder that has stopped takes no more frames. A frame it did not
        /// take is refused when the recording is required, and passes otherwise.
        #[tokio::test]
        async fn a_frame_a_stopped_recorder_did_not_take_is_refused_when_required() {
            let frame = tungstenite::Message::Binary(b"\x00ls\n".to_vec().into());
            for required in [true, false] {
                let (recorder_tx, recorder_rx) = mpsc::channel(1);
                drop(recorder_rx);
                let passed = record_stream_frame(
                    &recorder_tx,
                    &CancellationToken::new(),
                    required,
                    false,
                    &frame,
                )
                .await;
                assert_eq!(passed.is_err(), required);
            }
        }

        /// A frame the recording cannot hold (a text frame on a binary
        /// subprotocol, or one that is not base64 on a base64 one) ends a stream
        /// whose recording is required, before the frame is passed on. Not
        /// required, it passes, unrecorded. Frames the recording can read are
        /// recorded and passed on either way.
        #[tokio::test]
        async fn a_frame_the_recording_cannot_hold_ends_a_stream_whose_recording_is_required() {
            let stdout = tungstenite::Message::Binary(b"\x01file\n".to_vec().into());
            let base64_stdout = tungstenite::Message::Binary(b"1ZmlsZQo=".to_vec().into());
            for (base64_framing, readable, unreadable, stdout) in [
                (
                    false,
                    tungstenite::Message::Binary(b"\x00ls\n".to_vec().into()),
                    tungstenite::Message::Text("\x00id\n".into()),
                    stdout,
                ),
                (
                    true,
                    // "0" then base64 of "ls\n"
                    tungstenite::Message::Text("0bHMK".into()),
                    tungstenite::Message::Text("0%%%".into()),
                    base64_stdout.clone(),
                ),
                (
                    true,
                    // A binary frame is decoded the same way
                    tungstenite::Message::Binary(b"0bHMK".to_vec().into()),
                    tungstenite::Message::Binary(b"0%%%".to_vec().into()),
                    base64_stdout,
                ),
            ] {
                let readable_frame = b"\x00ls\n".to_vec();
                let frames = vec![readable.clone(), unreadable.clone(), stdout.clone()];

                let (result, passed_on, recorded) =
                    pump(frames.clone(), true, base64_framing).await;
                let error = format!("{:#}", result.expect_err("the stream ends"));
                assert!(
                    error.contains("Closing the Kubernetes stream: a frame cannot be recorded"),
                    "{error}"
                );
                assert!(
                    !passed_on.contains(&unreadable) && !passed_on.contains(&stdout),
                    "neither the frame nor anything after it is passed on: {passed_on:?}"
                );
                assert_eq!(recorded, [readable_frame.clone()]);

                let (result, passed_on, recorded) =
                    pump(frames.clone(), false, base64_framing).await;
                result.unwrap();
                assert_eq!(passed_on, frames);
                assert_eq!(recorded, [readable_frame, b"\x01file\n".to_vec()]);
            }
        }
    }

    /// An API request's record is written before the request is sent.
    #[cfg(target_os = "linux")]
    mod api_request_record {
        use std::collections::HashMap;
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::time::Duration;

        use tokio::sync::mpsc;
        use warpgate_common::WarpgateError;

        use super::super::{ApiRequestRecord, record_then_send};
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
            .map(|response| response.unwrap().status().as_u16());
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
                            })
                            .await;
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    r.assert_one_failure_line("write", false);
                }
            }
        }
    }
}
