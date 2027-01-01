//! Shared plumbing for Warpgate's browser client crates (`warpgate-web-ssh`,
//! `warpgate-web-desktop`). Both proxy a backend protocol to a WebSocket and need the
//! same machinery: a buffered outbound queue that survives brief reconnects, a session
//! phase the browser can render, a liveness flag, a disconnect grace timer, an in-memory
//! registry of live sessions, the admission gate and the WebSocket pump loop.
//!
//! Only the message type and the protocol-specific `create_session`/event loop differ,
//! so those live in each crate; everything here is generic over the message type `M`.

use std::collections::{HashMap, VecDeque};
use std::fmt::{Debug, Display};
use std::future::Future;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::{Sink, SinkExt, Stream, StreamExt};
use poem::web::websocket::Message;
use serde::Serialize;
use tokio::sync::futures::Notified;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::warn;
use warpgate_common::auth::{AuthStateUserInfo, RememberApprovalBy};
use warpgate_common::{
    FromTargetOptions, Protocol, UserFacingReason, UserId, UserSessionId, WarpgateError,
};
use warpgate_common_http::auth::FullUserAuthorization;
use warpgate_core::approvals::{Admission, GatedConnection, admit_target_session};
use warpgate_core::{
    AdmittedTarget, Services, SessionHandle, State, TargetAuthorization, UserSessionStateInit,
    WarpgateServerHandle, user_sessions,
};
use warpgate_db_entities::Target::TargetKind;

/// Session grace period: how long a session lingers without a WebSocket attached before the
/// manager reaps it, so a page reload / brief network blip can reattach and replay the buffer.
const DISCONNECT_GRACE: Duration = Duration::from_secs(60);

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// How long a WebSocket stays open once its session is to end, to tell the browser why.
const CLOSE_LIMIT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSessionPhase {
    AwaitingApproval,
    Connecting,
    Connected,
}

/// Session phase as reported to the frontend
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SessionPhase {
    AwaitingApproval,
    Connecting,
    Connected,
    Closed {
        reason: CloseReason,
        message: Option<String>,
    },
}

impl From<LiveSessionPhase> for SessionPhase {
    fn from(phase: LiveSessionPhase) -> Self {
        match phase {
            LiveSessionPhase::AwaitingApproval => Self::AwaitingApproval,
            LiveSessionPhase::Connecting => Self::Connecting,
            LiveSessionPhase::Connected => Self::Connected,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    ApprovalRejected,
    ApprovalTimedOut,
    Error,
    Disconnected,
    /// The browser session it was opened from has ended, or all of the user's.
    LoginEnded,
}

/// Asks a web client session to end, and keeps why it was asked to.
#[derive(Clone, Default)]
pub struct SessionEnd {
    cancel: CancellationToken,
    login_ended: Arc<AtomicBool>,
    /// The browser session it was opened from, with which it ends.
    opened_from: Option<UserSessionId>,
}

impl SessionEnd {
    /// Of a session opened from the browser session `opened_from`.
    pub fn new(opened_from: Option<UserSessionId>) -> Self {
        Self {
            opened_from,
            ..Self::default()
        }
    }

    fn request(&self) {
        self.cancel.cancel();
    }

    fn login_ended(&self) {
        // First: whoever sees the cancellation reads the reason.
        self.login_ended.store(true, Ordering::SeqCst);
        self.cancel.cancel();
    }

    /// Whether the browser session has ended by its row, which is ended before
    /// anyone is told of the close.
    async fn has_login_ended(&self, services: &Services) -> bool {
        let open = user_sessions::all_open(&services.db, self.opened_from.as_slice()).await;
        !open.unwrap_or_else(|error| {
            warn!(%error, "Could not check the sign-in of a web client session");
            true
        })
    }

    fn reason(&self) -> CloseReason {
        if self.login_ended.load(Ordering::SeqCst) {
            CloseReason::LoginEnded
        } else {
            CloseReason::Disconnected
        }
    }
}

pub struct WebSessionHandle(SessionEnd);

impl SessionHandle for WebSessionHandle {
    fn close(&mut self) {
        self.0.request();
    }

    fn login_ended(&mut self) {
        self.0.login_ended();
    }
}

/// Whether a buffered outbound message may be dropped when the buffer is over budget.
///
/// Structural messages (session phase, resize, …) must return `false` — losing one desyncs
/// the client. A terminal's byte stream can shed the oldest output; a desktop can shed old
/// framebuffer deltas but never a resize. Each crate's `ServerMessage` implements this.
pub trait Sheddable {
    fn is_droppable(&self) -> bool;

    /// What a droppable message counts towards [`MAX_DROPPABLE_BYTES`]; `0` for one of
    /// a kind that is small enough to be limited by number alone.
    fn droppable_bytes(&self) -> usize {
        0
    }

    /// Whether `earlier` no longer matters once this message is queued. It is then
    /// removed, even if it may not be shed.
    fn supersedes(&self, _earlier: &Self) -> bool {
        false
    }
}

/// How many bytes of droppable messages are kept for a slow or disconnected client,
/// besides the newest one.
const MAX_DROPPABLE_BYTES: usize = 32 * 1024 * 1024;

/// outbound queue and latest phase
struct Outbox<M> {
    buffer: VecDeque<M>,
    /// Max retained *droppable* messages; non-droppable ones are never counted or shed.
    shed_cap: usize,
    phase: SessionPhase,
    /// The latest phase is still in `buffer`, not yet delivered
    phase_queued: bool,
}

impl<M: Sheddable + From<SessionPhase>> Outbox<M> {
    fn new(initial_capacity: usize, shed_cap: usize) -> Self {
        Self {
            buffer: VecDeque::with_capacity(initial_capacity),
            shed_cap,
            phase: SessionPhase::Connecting,
            phase_queued: false,
        }
    }

    /// Queue a message, shedding the oldest droppable messages beyond `shed_cap` or
    /// [`MAX_DROPPABLE_BYTES`] (never a structural one, nor `msg` itself). The buffer stays
    /// small, so the scan is over a handful of items.
    fn enqueue(&mut self, msg: M) {
        let droppable = msg.is_droppable();
        self.buffer.retain(|earlier| !msg.supersedes(earlier));
        self.buffer.push_back(msg);
        if droppable {
            while self.over_budget() {
                let Some(idx) = self.buffer.iter().position(Sheddable::is_droppable) else {
                    break;
                };
                self.buffer.remove(idx);
            }
        }
    }

    fn over_budget(&self) -> bool {
        let droppable = || self.buffer.iter().filter(|m| m.is_droppable());
        let count = droppable().count();
        let bytes: usize = droppable().map(Sheddable::droppable_bytes).sum();
        count > self.shed_cap || (count > 1 && bytes > MAX_DROPPABLE_BYTES)
    }

    fn transition(&mut self, phase: SessionPhase) {
        self.phase = phase.clone();
        self.phase_queued = true;
        self.enqueue(M::from(phase));
    }

    /// Re-send the current phase to a newly attached client, unless it is already
    /// queued: a duplicate `connected` makes the web SSH client open a second channel.
    fn replay_phase(&mut self) {
        if !self.phase_queued {
            self.transition(self.phase.clone());
        }
    }

    fn drain(&mut self) -> Vec<M> {
        self.phase_queued = false;
        self.buffer.drain(..).collect()
    }

    const fn is_closed(&self) -> bool {
        matches!(self.phase, SessionPhase::Closed { .. })
    }

    /// The last messages for one WebSocket. They always say that the session is
    /// closed: also when another WebSocket has taken that message, or, with
    /// `reason`, when the session has not finished closing.
    fn drain_closing(&mut self, reason: CloseReason) -> Vec<M> {
        let told = self.phase_queued && self.is_closed();
        let mut messages = self.drain();
        if !told {
            let closed = if self.is_closed() {
                self.phase.clone()
            } else {
                SessionPhase::Closed {
                    reason,
                    message: None,
                }
            };
            messages.push(M::from(closed));
        }
        messages
    }
}

/// The WebSockets attached to a session, and the grace timer that runs while there are none.
#[derive(Default)]
struct Attachments {
    sockets: usize,
    timer: Option<JoinHandle<()>>,
}

/// Protocol-agnostic session core: identity, a bounded replayable outbound buffer, the
/// session phase, the request to end, and the disconnect grace timer.
/// Each crate wraps this with its protocol-specific backend handles and input methods
/// (and `Deref`s to it for the shared surface).
pub struct WebSession<M> {
    id: UserSessionId,
    user_id: UserId,
    target_name: String,
    target_kind: TargetKind,

    // Kept alive so the registered Warpgate session (and its DB row) isn't dropped early.
    server_handle: Arc<Mutex<WarpgateServerHandle>>,

    end: SessionEnd,
    /// It closed without being asked to (the target hung up, say).
    ended_by_itself: AtomicBool,

    outbox: Mutex<Outbox<M>>,
    output_notify: Notify,

    attachments: Mutex<Attachments>,
}

impl<M: Sheddable + From<SessionPhase>> WebSession<M> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: UserSessionId,
        user_id: UserId,
        target_name: String,
        target_kind: TargetKind,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        end: SessionEnd,
        initial_capacity: usize,
        shed_cap: usize,
    ) -> Self {
        Self {
            id,
            user_id,
            target_name,
            target_kind,
            server_handle,
            end,
            ended_by_itself: AtomicBool::new(false),
            outbox: Mutex::new(Outbox::new(initial_capacity, shed_cap)),
            output_notify: Notify::new(),
            attachments: Mutex::default(),
        }
    }

    /// Queue an outbound message and wake any waiting sender.
    pub async fn push(&self, msg: M) {
        self.outbox.lock().await.enqueue(msg);
        self.output_notify.notify_waiters();
    }

    pub async fn set_phase(&self, phase: LiveSessionPhase) {
        self.transition(phase.into()).await;
    }

    async fn transition(&self, phase: SessionPhase) {
        self.outbox.lock().await.transition(phase);
        self.output_notify.notify_waiters();
    }

    async fn end(&self, reason: CloseReason, message: Option<String>) {
        // Read before the session is taken down, which cancels it in any case.
        if !self.end.cancel.is_cancelled() {
            self.ended_by_itself.store(true, Ordering::SeqCst);
        }
        self.transition(SessionPhase::Closed { reason, message })
            .await;
    }

    pub async fn replay_phase(&self) {
        self.outbox.lock().await.replay_phase();
        self.output_notify.notify_waiters();
    }

    pub async fn drain_buffer(&self) -> Vec<M> {
        self.outbox.lock().await.drain()
    }

    pub fn wait_buffer(&self) -> Notified<'_> {
        self.output_notify.notified()
    }

    pub const fn id(&self) -> UserSessionId {
        self.id
    }

    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    pub fn target_name(&self) -> &str {
        &self.target_name
    }

    pub const fn target_kind(&self) -> &TargetKind {
        &self.target_kind
    }

    /// What is queued, or `None` once the session is closed: then
    /// [`Outbox::drain_closing`] has the rest.
    async fn next_messages(&self) -> Option<Vec<M>> {
        let mut outbox = self.outbox.lock().await;
        (!outbox.is_closed()).then(|| outbox.drain())
    }

    async fn closed(&self) {
        loop {
            let notified = self.wait_buffer();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.outbox.lock().await.is_closed() {
                return;
            }
            notified.await;
        }
    }

    /// Resolves when the session is asked to end; never for one that ends by itself.
    async fn end_requested(&self) {
        self.end.cancel.cancelled().await;
        if self.ended_by_itself.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
    }

    pub const fn cancellation(&self) -> &CancellationToken {
        &self.end.cancel
    }

    pub const fn server_handle(&self) -> &Arc<Mutex<WarpgateServerHandle>> {
        &self.server_handle
    }

    /// Ask the lifecycle task to tear this session down (admin disconnect, reaping).
    pub fn abort(&self) {
        self.end.request();
    }

    /// Forward cancellation event into mpsc channel
    pub fn forward_cancellation(&self, abort_tx: UnboundedSender<()>) {
        let cancel = self.end.cancel.clone();
        tokio::spawn(async move {
            cancel.cancelled().await;
            let _ = abort_tx.send(());
        });
    }

    /// Arm the grace timer that reaps this session if no client attaches in time.
    /// Does nothing while a client is attached.
    pub async fn start_disconnect_timer<S: ManagedSession>(&self, registry: ClientManager<S>) {
        let mut attachments = self.attachments.lock().await;
        if attachments.sockets > 0 {
            return;
        }
        let id = self.id;
        let timer = tokio::spawn(async move {
            tokio::time::sleep(DISCONNECT_GRACE).await;
            registry.remove_session(id).await;
        });
        if let Some(earlier) = attachments.timer.replace(timer) {
            earlier.abort();
        }
    }

    /// Counts a WebSocket in: the session is kept until as many have left.
    async fn attach(&self) {
        let mut attachments = self.attachments.lock().await;
        attachments.sockets = attachments.sockets.saturating_add(1);
        if let Some(timer) = attachments.timer.take() {
            timer.abort();
        }
    }

    /// Counts a WebSocket out, and says whether it was the last. The last one to leave
    /// starts the grace timer.
    async fn detach<S: ManagedSession>(&self, registry: ClientManager<S>) -> bool {
        let last = {
            let mut attachments = self.attachments.lock().await;
            attachments.sockets = attachments.sockets.saturating_sub(1);
            attachments.sockets == 0
        };
        self.start_disconnect_timer(registry).await;
        last
    }
}

/// A live session held by a [`ClientManager`].
pub trait ManagedSession: Send + Sync + 'static {
    fn id(&self) -> UserSessionId;
    fn user_id(&self) -> UserId;
    /// Invoked when the manager drops this session (abort the backend)
    fn on_removed(&self);
}

/// Registers a web client session of `user_info` that ends with `opened_from`, the
/// browser session it is opened from; see [`State::register_web_client_session`]. `end`
/// is the one the session is then made with.
pub async fn register_web_client_session(
    services: &Services,
    opened_from: Option<UserSessionId>,
    user_info: AuthStateUserInfo,
    protocol: Protocol,
    remote_address: Option<SocketAddr>,
    end: &SessionEnd,
) -> Result<Arc<Mutex<WarpgateServerHandle>>, WarpgateError> {
    State::register_web_client_session(
        &services.state,
        opened_from,
        user_info,
        protocol,
        UserSessionStateInit {
            remote_address,
            handle: Box::new(WebSessionHandle(end.clone())),
        },
    )
    .await
}

/// `connect` connects to target and relays until the backend is done
pub async fn run_web_client_lifecycle<S, M, O, E, Fut>(
    session: &Arc<S>,
    registry: ClientManager<S>,
    services: &Services,
    authorization: TargetAuthorization<O>,
    remote_address: Option<SocketAddr>,
    connect: impl FnOnce(AdmittedTarget<O>) -> Fut,
) where
    S: ManagedSession + Deref<Target = WebSession<M>>,
    M: Sheddable + From<SessionPhase>,
    O: FromTargetOptions + Send + Sync,
    E: Display + UserFacingReason,
    Fut: Future<Output = Result<(), E>>,
{
    let _cancel_on_exit = session.cancellation().clone().drop_guard();
    let cancel = session.cancellation();
    // Cancellation drops the gate future, which withdraws the approval request.
    let admission = tokio::select! {
        () = cancel.cancelled() => None,
        admission = admit(session, services, authorization, remote_address) => Some(admission),
    };
    let admission = match admission {
        // Closed in the database. If that is because the sign-in has ended, this
        // node is told of it at any moment.
        Some(Ok(Admission::Expired) | Err(WarpgateError::UserSessionEnded))
            if session.end.has_login_ended(services).await =>
        {
            session.end.login_ended();
            None
        }
        admission => admission,
    };
    let (reason, message) = match admission {
        Some(Ok(Admission::Admitted(admitted))) if !cancel.is_cancelled() => {
            match connect(admitted).await {
                Err(error) if !cancel.is_cancelled() => {
                    (CloseReason::Error, Some(error.user_facing_reason()))
                }
                // The backend ended because we told it to.
                _ => (session.end.reason(), None),
            }
        }
        Some(Ok(Admission::Admitted(_))) | None => (session.end.reason(), None),
        Some(Ok(Admission::Refused)) => (CloseReason::ApprovalRejected, None),
        Some(Ok(Admission::Expired)) => (CloseReason::ApprovalTimedOut, None),
        Some(Err(error)) => {
            warn!(session=%session.id(), %error, "Failed to admit the web client session");
            (CloseReason::Error, Some(error.user_facing_reason()))
        }
    };
    session.end(reason, message).await;
    registry.remove_session(session.id()).await;
}

async fn admit<M, O>(
    session: &WebSession<M>,
    services: &Services,
    authorization: TargetAuthorization<O>,
    remote_address: Option<SocketAddr>,
) -> Result<Admission<O>, WarpgateError>
where
    M: Sheddable + From<SessionPhase>,
    O: FromTargetOptions + Send + Sync,
{
    admit_target_session(
        services,
        session.server_handle(),
        authorization,
        GatedConnection {
            remote_ip: remote_address.map(|address| address.ip()),
            credentials: RememberApprovalBy::Nothing,
        },
        || async {
            session.set_phase(LiveSessionPhase::AwaitingApproval).await;
            Ok(())
        },
    )
    .await
}

/// In-memory registry of live sessions, keyed by id. Each crate wraps this and adds its own
/// protocol-specific `create_session`.
pub struct ClientManager<S> {
    sessions: Arc<Mutex<HashMap<UserSessionId, Arc<S>>>>,
}

impl<S> Default for ClientManager<S> {
    fn default() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

// avoid S: Clone
impl<S> Clone for ClientManager<S> {
    fn clone(&self) -> Self {
        Self {
            sessions: self.sessions.clone(),
        }
    }
}

impl<S: ManagedSession> ClientManager<S> {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn lookup_user_session(
        &self,
        id: UserSessionId,
        user: &FullUserAuthorization,
    ) -> Option<Arc<S>> {
        self.sessions
            .lock()
            .await
            .get(&id)
            .filter(|session| session.user_id() == user.user_id())
            .cloned()
    }

    pub async fn try_insert(
        &self,
        session: Arc<S>,
        max_per_user: usize,
    ) -> Result<(), WarpgateError> {
        let mut sessions = self.sessions.lock().await;
        let live = sessions
            .values()
            .filter(|s| s.user_id() == session.user_id())
            .count();
        if live >= max_per_user {
            return Err(WarpgateError::SessionLimitReached);
        }
        sessions.insert(session.id(), session);
        Ok(())
    }

    pub async fn remove_session(&self, id: UserSessionId) {
        if let Some(session) = self.sessions.lock().await.remove(&id) {
            session.on_removed();
        }
    }
}

/// Why [`run_stream_loop`] stops.
enum StreamEnd {
    /// The browser is gone.
    Detached,
    /// The session is asked to end.
    Asked,
    /// The browser session of the WebSocket has ended, but not the session.
    LoginEnded,
    /// The session ended by itself.
    Ended,
}

enum StreamEvent<T> {
    /// The session has something for the browser.
    Queued,
    Keepalive,
    Received(T),
}

/// Pumps `session` to and from the browser's `socket` until either closes. The
/// session counts as attached for as long, see [`DISCONNECT_GRACE`].
///
/// `login_ended` resolves when the browser session the socket was opened from
/// ends. The web client session is then ended too, closing its connection to the
/// target, if it was opened from a browser session: that is the same one. One opened
/// with an API token goes on, and only this socket is told `login_ended` and closed.
///
/// Once the session is asked to end, nothing more the browser sends is read. The
/// browser is told that the session is closed, and why, and the socket is closed,
/// within [`CLOSE_LIMIT`]. When the session ends by itself, the browser first gets
/// all of its output, however long that takes.
///
/// Returns whether no other socket is attached any more.
pub async fn run_stream_loop<S, M, E, Fut>(
    session: &Arc<S>,
    registry: ClientManager<S>,
    socket: impl Stream<Item = Result<Message, E>> + Sink<Message>,
    login_ended: impl Future<Output = ()>,
    encode: impl Fn(&M) -> Message,
    mut decode_and_handle: impl FnMut(String) -> Fut,
) -> bool
where
    S: ManagedSession + Deref<Target = WebSession<M>>,
    M: Sheddable + From<SessionPhase>,
    Fut: Future<Output = ()> + Send,
{
    session.attach().await;
    let (mut sink, mut stream) = socket.split();

    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // consume the immediate first tick

    let asked = async {
        tokio::select! {
            biased;
            () = session.end_requested() => StreamEnd::Asked,
            () = login_ended => {
                if session.end.opened_from.is_some() {
                    session.end.login_ended();
                    StreamEnd::Asked
                } else {
                    StreamEnd::LoginEnded
                }
            }
        }
    };
    tokio::pin!(asked);

    let end = loop {
        let notified = session.wait_buffer();
        tokio::pin!(notified);
        notified.as_mut().enable();

        // flush entire outbound buffer before reading inputs
        let Some(messages) = session.next_messages().await else {
            break if session.ended_by_itself.load(Ordering::SeqCst) {
                StreamEnd::Ended
            } else {
                StreamEnd::Asked
            };
        };
        if !messages.is_empty() {
            tokio::select! {
                biased;
                end = asked.as_mut() => break end,
                sent = send_all(&mut sink, messages.iter().map(&encode)) => {
                    if sent.is_err() {
                        break StreamEnd::Detached;
                    }
                }
            }
        }

        // Taken in any order: a steady output must not keep input waiting.
        let next = async {
            tokio::select! {
                () = notified.as_mut() => StreamEvent::Queued,
                _ = keepalive.tick() => StreamEvent::Keepalive,
                message = stream.next() => StreamEvent::Received(message),
            }
        };
        let event = tokio::select! {
            biased;
            end = asked.as_mut() => break end,
            event = next => event,
        };
        match event {
            StreamEvent::Queued => {}
            StreamEvent::Keepalive => {
                tokio::select! {
                    biased;
                    end = asked.as_mut() => break end,
                    sent = sink.send(Message::Ping(vec![])) => {
                        if sent.is_err() {
                            break StreamEnd::Detached;
                        }
                    }
                }
            }
            StreamEvent::Received(message) => match message {
                Some(Ok(Message::Text(text))) => decode_and_handle(text).await,
                Some(Ok(Message::Close(_))) | None => break StreamEnd::Detached,
                _ => {}
            },
        }
    };

    let deadline = Instant::now() + CLOSE_LIMIT;
    if matches!(end, StreamEnd::Asked) {
        let _ = timeout_at(deadline, session.closed()).await;
    }
    if !matches!(end, StreamEnd::Detached) {
        let messages = if matches!(end, StreamEnd::LoginEnded) {
            // What is queued is for the next to attach.
            let (reason, message) = (CloseReason::LoginEnded, None);
            vec![SessionPhase::Closed { reason, message }.into()]
        } else {
            let reason = session.end.reason();
            session.outbox.lock().await.drain_closing(reason)
        };
        let messages = messages.iter().map(&encode).chain([Message::Close(None)]);
        let sent = send_all(&mut sink, messages);
        // Polled once even when the time is up.
        let _ = match end {
            StreamEnd::Asked | StreamEnd::LoginEnded => {
                timeout_at(deadline, sent).await.unwrap_or(Ok(()))
            }
            _ => sent.await,
        };
    }

    session.detach(registry).await
}

async fn send_all<K: Sink<Message> + Unpin>(
    sink: &mut K,
    messages: impl Iterator<Item = Message>,
) -> Result<(), K::Error> {
    for message in messages {
        sink.feed(message).await?;
    }
    sink.flush().await
}

#[cfg(test)]
mod stream_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct TestMessage(SessionPhase);

    impl From<SessionPhase> for TestMessage {
        fn from(phase: SessionPhase) -> Self {
            Self(phase)
        }
    }

    impl Sheddable for TestMessage {
        fn is_droppable(&self) -> bool {
            false
        }
    }

    fn outbox() -> Outbox<TestMessage> {
        Outbox::new(0, 16)
    }

    #[test]
    fn replay_does_not_repeat_an_undelivered_phase() {
        let mut outbox = outbox();
        outbox.transition(SessionPhase::Connecting);
        outbox.transition(SessionPhase::Connected);

        // the first WebSocket attaches before anything was delivered
        outbox.replay_phase();

        assert_eq!(
            outbox.drain(),
            vec![
                TestMessage(SessionPhase::Connecting),
                TestMessage(SessionPhase::Connected),
            ]
        );
    }

    #[test]
    fn replay_resends_the_phase_after_delivery() {
        let mut outbox = outbox();
        outbox.transition(SessionPhase::Connected);
        outbox.drain();

        // a reconnecting WebSocket needs the current phase again
        outbox.replay_phase();
        outbox.replay_phase();

        assert_eq!(outbox.drain(), vec![TestMessage(SessionPhase::Connected)]);
    }

    #[derive(Debug, PartialEq)]
    struct Frame(usize);

    impl From<SessionPhase> for Frame {
        fn from(_: SessionPhase) -> Self {
            Self(0)
        }
    }

    impl Sheddable for Frame {
        fn is_droppable(&self) -> bool {
            self.0 > 0
        }

        fn droppable_bytes(&self) -> usize {
            self.0
        }
    }

    #[test]
    fn large_frames_are_shed_by_bytes_but_never_the_newest() {
        let mut outbox = Outbox::<Frame>::new(0, 16);
        outbox.transition(SessionPhase::Connected);
        for _ in 0..3 {
            outbox.enqueue(Frame(MAX_DROPPABLE_BYTES / 2));
        }
        assert_eq!(outbox.buffer.len(), 3);
        outbox.enqueue(Frame(2 * MAX_DROPPABLE_BYTES));
        assert_eq!(
            outbox.drain(),
            vec![Frame(0), Frame(2 * MAX_DROPPABLE_BYTES)]
        );
    }
}
