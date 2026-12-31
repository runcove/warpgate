use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures::{Sink, SinkExt, Stream, StreamExt};
use poem::web::websocket::{Message, WebSocketConfig as BrowserConfig};
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig as TargetConfig;
use tokio_tungstenite::tungstenite::{self, Utf8Bytes};

pub trait TungsteniteCompatibleWebsocketMessage {
    fn to_tungstenite_message(self) -> tungstenite::Message;
    fn from_tungstenite_message(m: tungstenite::Message) -> Self;
}

impl TungsteniteCompatibleWebsocketMessage for Message {
    fn to_tungstenite_message(self) -> tungstenite::Message {
        match self {
            Self::Binary(data) => tungstenite::Message::Binary(data.into()),
            Self::Text(text) => tungstenite::Message::Text(text.into()),
            Self::Ping(data) => tungstenite::Message::Ping(data.into()),
            Self::Pong(data) => tungstenite::Message::Pong(data.into()),
            Self::Close(data) => {
                tungstenite::Message::Close(data.map(|data| tungstenite::protocol::CloseFrame {
                    code: u16::from(data.0).into(),
                    reason: Utf8Bytes::from(data.1),
                }))
            }
        }
    }

    fn from_tungstenite_message(msg: tungstenite::Message) -> Self {
        match msg {
            tungstenite::Message::Binary(data) => Self::Binary(data.to_vec()),
            tungstenite::Message::Text(text) => Self::Text(text.to_string()),
            tungstenite::Message::Ping(data) => Self::Ping(data.to_vec()),
            tungstenite::Message::Pong(data) => Self::Pong(data.to_vec()),
            tungstenite::Message::Close(data) => {
                Self::Close(data.map(|data| (u16::from(data.code).into(), data.reason.to_string())))
            }
            tungstenite::Message::Frame(_) => unreachable!(),
        }
    }
}

impl TungsteniteCompatibleWebsocketMessage for reqwest_websocket::Message {
    fn to_tungstenite_message(self) -> tungstenite::Message {
        match self {
            Self::Binary(data) => tungstenite::Message::Binary(data),
            Self::Text(text) => tungstenite::Message::Text(Utf8Bytes::from(text)),
            Self::Ping(data) => tungstenite::Message::Ping(data),
            Self::Pong(data) => tungstenite::Message::Pong(data),
            Self::Close { code, reason } => {
                tungstenite::Message::Close(Some(tungstenite::protocol::CloseFrame {
                    code: u16::from(code).into(),
                    reason: Utf8Bytes::from(reason),
                }))
            }
        }
    }

    fn from_tungstenite_message(msg: tungstenite::Message) -> Self {
        match msg {
            tungstenite::Message::Binary(data) => Self::Binary(data),
            tungstenite::Message::Text(text) => Self::Text(text.to_string()),
            tungstenite::Message::Ping(data) => Self::Ping(data),
            tungstenite::Message::Pong(data) => Self::Pong(data),
            tungstenite::Message::Close(data) => Self::Close {
                code: data
                    .as_ref()
                    .map_or(reqwest_websocket::CloseCode::Normal, |data| {
                        u16::from(data.code).into()
                    }),
                reason: data.map_or_default(|data| data.reason.to_string()),
            },
            tungstenite::Message::Frame(_) => unreachable!(),
        }
    }
}

impl TungsteniteCompatibleWebsocketMessage for tungstenite::Message {
    fn to_tungstenite_message(self) -> tungstenite::Message {
        self
    }

    fn from_tungstenite_message(msg: tungstenite::Message) -> Self {
        msg
    }
}

/// A WebSocket that could not be opened to an upstream (a target, or a peer
/// node), as the gateway error it becomes. A refused upgrade keeps only its
/// status: the headers and body of the upstream's answer (a `Set-Cookie`, a
/// `Location`) would reach the log.
pub fn websocket_connect_failed(error: tungstenite::Error) -> poem::Error {
    match error {
        tungstenite::Error::Http(response) => poem::Error::from_string(
            format!(
                "the upstream refused the WebSocket upgrade with status {}",
                response.status()
            ),
            poem::http::StatusCode::BAD_GATEWAY,
        ),
        error => poem::error::BadGateway(error),
    }
}

/// The largest message the WebSocket library takes by default.
const DEFAULT_MESSAGE_LIMIT: usize = 64 << 20;

/// What a proxied WebSocket may hold unsent in the library, its
/// `max_write_buffer_size`, when messages have at most `message_limit` bytes, or
/// the library's default. There is room for the largest message and for answers
/// to pings beside it.
pub fn websocket_write_buffer_limit(message_limit: Option<usize>) -> usize {
    message_limit.unwrap_or(DEFAULT_MESSAGE_LIMIT) + (1 << 20)
}

/// The settings of a proxied WebSocket on the side Warpgate serves, whose
/// messages, and the frames of one, have at most `message_limit` bytes, or as
/// many as the library takes by default.
pub fn served_websocket_config(message_limit: Option<usize>) -> BrowserConfig {
    let config =
        BrowserConfig::default().max_write_buffer_size(websocket_write_buffer_limit(message_limit));
    if message_limit.is_none() {
        return config;
    }
    config
        .max_message_size(message_limit)
        .max_frame_size(message_limit)
}

/// [`served_websocket_config`] for the side Warpgate connects to.
pub fn connected_websocket_config(message_limit: Option<usize>) -> TargetConfig {
    let config =
        TargetConfig::default().max_write_buffer_size(websocket_write_buffer_limit(message_limit));
    if message_limit.is_none() {
        return config;
    }
    config
        .max_message_size(message_limit)
        .max_frame_size(message_limit)
}

/// Upper bound on what waits in one direction of [`pump_websockets`], in
/// messages.
pub const PUMP_QUEUE_HIGH_WATER: usize = 4096;

/// Upper bound on what waits in one direction of [`pump_websockets`], in payload
/// bytes. A message count alone does not bound memory: tungstenite accepts
/// messages of up to 64 MiB. A message larger than this waits until it is the
/// only one.
pub const PUMP_QUEUE_HIGH_WATER_BYTES: usize = 32 << 20;

/// How long a direction of [`pump_websockets`] goes on while the sink finishes
/// no message at all: while the reader waits for room, and once the source has
/// ended. Only whole messages can be seen to be taken, so this also has to be
/// enough for the largest one on a slow connection.
pub const PUMP_STALL_LIMIT: Duration = Duration::from_secs(300);

/// How long a direction of [`pump_websockets`] may take in all, from the end of
/// its source, to deliver what still waits. It ends one whose receiver takes a
/// message now and then, each within [`PUMP_STALL_LIMIT`].
pub const PUMP_FINISH_LIMIT: Duration = Duration::from_secs(3600);

/// How long a direction of [`pump_websockets`] whose source is ending goes on
/// while nothing waits to be delivered: for the answer to the close frame, or for
/// the last word of a WebSocket that nothing can be written to any more. One
/// whose connection has ended says so at once.
const PUMP_LAST_WAIT: Duration = Duration::from_secs(10);

/// How many pings a WebSocket may send before the answers to them have to be
/// with it. The library answers each at once, whether or not the peer takes the
/// answers, and a message counts as sent only when no answer waits either: a
/// peer that sends a ping for each message it reads would get nothing but
/// answers. Reading from it then pauses until what waits for it is sent.
const PUMP_PINGS_PER_SEND: usize = 32;

/// How long such a pause may last. After it, as many pings are read again, so a
/// peer that takes nothing is still heard.
const PUMP_PING_PAUSE: Duration = Duration::from_secs(10);

/// How many messages the reader takes before it lets the writer run. One read
/// from the socket can hold thousands of small frames, all ready at once;
/// without a pause they would fill the queue while the sink is free.
const PUMP_READ_BURST: usize = 32;

/// What one pump has read and its sink has not finished taking, the message
/// being sent included.
#[derive(Default)]
struct PumpBacklog {
    messages: AtomicUsize,
    bytes: AtomicUsize,
    /// For the reader that waits for room.
    sent: Notify,
    /// For [`PumpBacklog::limit_the_end`].
    progress: Notify,
}

impl PumpBacklog {
    /// Counts a message of `len` bytes in, once there is room for it. Fails when
    /// the sink finishes no message for [`PUMP_STALL_LIMIT`].
    async fn add(&self, len: usize) -> anyhow::Result<()> {
        while !self.has_room(len) {
            tokio::time::timeout(PUMP_STALL_LIMIT, self.sent.notified())
                .await
                .map_err(|_| self.stalled())?;
        }
        self.messages.fetch_add(1, Ordering::AcqRel);
        self.bytes.fetch_add(len, Ordering::AcqRel);
        Ok(())
    }

    fn has_room(&self, len: usize) -> bool {
        let messages = self.messages.load(Ordering::Acquire);
        let bytes = self.bytes.load(Ordering::Acquire);
        // One message is always let in, however large: it would wait forever.
        messages == 0
            || (messages < PUMP_QUEUE_HIGH_WATER
                && bytes.saturating_add(len) <= PUMP_QUEUE_HIGH_WATER_BYTES)
    }

    fn is_empty(&self) -> bool {
        self.messages.load(Ordering::Acquire) == 0
    }

    /// Counts a message of `len` bytes out, once the sink has taken it whole.
    fn remove(&self, len: usize) {
        self.messages.fetch_sub(1, Ordering::AcqRel);
        self.bytes.fetch_sub(len, Ordering::AcqRel);
        self.sent.notify_one();
        self.progress.notify_one();
    }

    fn stalled(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "the receiver of a WebSocket finished no message for {} seconds while {} messages ({} bytes) waited for it",
            PUMP_STALL_LIMIT.as_secs(),
            self.messages.load(Ordering::Acquire),
            self.bytes.load(Ordering::Acquire),
        )
    }

    /// Bounds a direction whose source is ending. Resolves with the direction's
    /// result when it has to end before it is done:
    ///
    /// - with an error when the sink finishes no message for
    ///   [`PUMP_STALL_LIMIT`], or messages still wait after
    ///   [`PUMP_FINISH_LIMIT`];
    /// - without one when all is delivered and, within [`PUMP_LAST_WAIT`], the
    ///   source did not hang up after its close frame or the sink's peer did not
    ///   answer it;
    /// - with the write's error when the source is only known to have ended
    ///   because nothing can be written to it, and it stays silent as long.
    async fn limit_the_end(&self, source: &PumpPeer) -> anyhow::Result<()> {
        source
            .reached(|state| state.read.is_some() || state.write_failed)
            .await;
        let deadline = Instant::now() + PUMP_FINISH_LIMIT;
        loop {
            let was_empty = self.is_empty();
            let limit = if was_empty {
                PUMP_LAST_WAIT
            } else {
                PUMP_STALL_LIMIT
            };
            let until = deadline.min(Instant::now() + limit);
            if tokio::time::timeout_at(until, self.progress.notified())
                .await
                .is_ok()
            {
                continue;
            }
            match (was_empty, self.is_empty()) {
                (true, true) if source.state.borrow().read.is_none() => {
                    return Err(source.take_write_error());
                }
                (true, true) => return Ok(()),
                _ if Instant::now() >= deadline => anyhow::bail!(
                    "the receiver of a WebSocket did not take what waited for it within {} seconds of the sender's end",
                    PUMP_FINISH_LIMIT.as_secs(),
                ),
                (false, false) => return Err(self.stalled()),
                // A message has come in since, so the other limit applies.
                _ => {}
            }
        }
    }
}

/// How the reading half of a WebSocket has ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadEnd {
    /// In order: it sent a close frame, or its connection ended after one.
    Closed,
    Failed,
}

#[derive(Default)]
struct PeerState {
    read: Option<ReadEnd>,
    write_failed: bool,
    /// The other side's close frame has been passed on to it.
    close_passed_on: bool,
}

/// What the two directions know about one of the two WebSockets. One direction
/// reads from it, the other writes to it.
#[derive(Default)]
struct PumpPeer {
    state: watch::Sender<PeerState>,
    write_error: Mutex<Option<anyhow::Error>>,
    /// Pings read from it since everything was last sent to it, or since the
    /// last pause.
    pings: AtomicUsize,
    /// How often everything for it was sent, for [`PumpPeer::ping_read`].
    sent: watch::Sender<u64>,
    /// Asks the direction that writes to it to send the answers to its pings.
    flush: Notify,
}

impl PumpPeer {
    async fn reached(&self, condition: impl FnMut(&PeerState) -> bool) {
        // Fails only once the sender is gone, which `self` holds.
        let _ = self.state.subscribe().wait_for(condition).await;
    }

    /// Its close frame was read, or its end after one.
    fn closed(&self) {
        self.state
            .send_modify(|state| state.read = Some(ReadEnd::Closed));
    }

    /// Reading from it failed. The error is returned as `Ok` when what it sent
    /// before is still to be delivered first.
    fn read_failed(&self, error: anyhow::Error) -> anyhow::Result<Option<anyhow::Error>> {
        let mut result = Ok(Some(error));
        self.state.send_modify(|state| {
            if state.read == Some(ReadEnd::Closed) {
                return;
            }
            if state.close_passed_on {
                // It hung up on the close frame without an answer.
                state.read = Some(ReadEnd::Closed);
                result = Ok(None);
                return;
            }
            state.read = Some(ReadEnd::Failed);
            if state.write_failed {
                result = Err(self.take_write_error());
            }
        });
        result
    }

    /// Writing to it failed, which is an error only if its connection broke. If
    /// it closed in order, its close frame may still wait to be read, behind
    /// what it sent before: the direction that reads from it finds out.
    fn write_failed(&self, error: anyhow::Error) -> anyhow::Result<()> {
        let mut result = Ok(());
        self.state.send_modify(|state| match state.read {
            Some(ReadEnd::Closed) => {}
            Some(ReadEnd::Failed) => result = Err(error),
            None => {
                state.write_failed = true;
                *self
                    .write_error
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(error);
            }
        });
        result
    }

    fn take_write_error(&self) -> anyhow::Error {
        self.write_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| anyhow::anyhow!("writing to a WebSocket failed"))
    }

    /// Sends it `message`, or drops the message if it no longer takes any.
    async fn send<M, D>(&self, sink: &mut D, message: M) -> anyhow::Result<()>
    where
        D: Sink<M> + Unpin,
        anyhow::Error: From<D::Error>,
    {
        self.written(sink.send(message)).await
    }

    /// Waits for `write`, unless it no longer takes any.
    async fn written<E>(&self, write: impl Future<Output = Result<(), E>>) -> anyhow::Result<()>
    where
        anyhow::Error: From<E>,
    {
        let result = tokio::select! {
            biased;
            () = self.reached(|state| state.read == Some(ReadEnd::Closed) || state.write_failed) => Ok(()),
            result = write => match result {
                Ok(()) => Ok(()),
                Err(error) => self.write_failed(error.into()),
            },
        };
        self.pings.store(0, Ordering::SeqCst);
        self.sent.send_modify(|sent| *sent = sent.wrapping_add(1));
        result
    }

    /// A ping was read from it. Waits when [`PUMP_PINGS_PER_SEND`] have come
    /// since everything was last sent to it, until that is so again.
    async fn ping_read(&self) {
        if self.pings.fetch_add(1, Ordering::SeqCst) + 1 < PUMP_PINGS_PER_SEND {
            return;
        }
        if self.state.borrow().close_passed_on {
            // The library answers no pings after a close frame.
            return;
        }
        // The next to finish counts, also when another begins at once.
        let mut sent = self.sent.subscribe();
        self.flush.notify_one();
        let _ = tokio::time::timeout(PUMP_PING_PAUSE, sent.changed()).await;
        self.pings.store(0, Ordering::SeqCst);
    }
}

/// Passes messages between two WebSockets, each given as its two halves, until
/// one direction ends. Returns the two directions, from `left` to `right` and
/// back, each with its callback; run both, and drop (or abort) the other when
/// one has ended: nothing of it is worth delivering any more.
///
/// Reading does not wait for each send: a reader half fills a bounded queue and
/// a writer half empties it. If a stalled send stopped the reading at once, two
/// peers that both write before they read would block each other, with both
/// sockets still open.
///
/// - A sink that falls [`PUMP_QUEUE_HIGH_WATER`] messages or
///   [`PUMP_QUEUE_HIGH_WATER_BYTES`] behind stops the reading until there is
///   room, which slows the sender down. If it finishes no message for
///   [`PUMP_STALL_LIMIT`] in that time, the direction fails. The message that
///   waits for room comes on top of the bounds.
/// - Each direction has a queue of its own: while one waits, the other goes on,
///   its pings, pongs and close frame included.
/// - The callback is awaited before its message is queued, so nothing reaches
///   the sink before its callback has succeeded. A slow callback slows the
///   reading.
/// - Messages, the close frame included, leave in the order they came.
/// - Answers to a WebSocket's pings do not hold back what is sent to it, and do
///   not pile up when it does not take them: see [`PUMP_PINGS_PER_SEND`].
/// - When a WebSocket closes, what it sent is still delivered, its close frame
///   included, and that direction then ends once the other side has answered the
///   close frame or hung up. Until then, messages for the side that has closed
///   are dropped. [`PUMP_STALL_LIMIT`] and [`PUMP_FINISH_LIMIT`] bound this, and
///   [`PUMP_LAST_WAIT`] once nothing waits any more.
/// - When reading from a WebSocket fails, what it sent is still sent first,
///   within the same bounds, unless the other side sends something meanwhile. A
///   failed callback ends its direction at once.
/// - Nothing here runs in a task of its own: dropping a direction (or aborting
///   its task) drops its queue unsent, the source and the sink, also while the
///   reader waits for room.
pub fn pump_websockets<LM, LE, LK, LS, LF, LFut, LFE, RM, RE, RK, RS, RF, RFut, RFE>(
    (left_sink, left_source): (LK, LS),
    (right_sink, right_source): (RK, RS),
    left_to_right: LF,
    right_to_left: RF,
) -> (
    impl Future<Output = anyhow::Result<()>>,
    impl Future<Output = anyhow::Result<()>>,
)
where
    LM: TungsteniteCompatibleWebsocketMessage,
    LS: Stream<Item = Result<LM, LE>> + Unpin,
    LK: Sink<LM> + Unpin,
    LF: FnMut(tungstenite::Message) -> LFut,
    LFut: Future<Output = Result<tungstenite::Message, LFE>>,
    RM: TungsteniteCompatibleWebsocketMessage,
    RS: Stream<Item = Result<RM, RE>> + Unpin,
    RK: Sink<RM> + Unpin,
    RF: FnMut(tungstenite::Message) -> RFut,
    RFut: Future<Output = Result<tungstenite::Message, RFE>>,
    anyhow::Error: From<LE> + From<LK::Error> + From<LFE> + From<RE> + From<RK::Error> + From<RFE>,
{
    let left = Arc::new(PumpPeer::default());
    let right = Arc::new(PumpPeer::default());
    (
        pump(
            left_source,
            right_sink,
            left_to_right,
            left.clone(),
            right.clone(),
        ),
        pump(right_source, left_sink, right_to_left, right, left),
    )
}

/// One direction of [`pump_websockets`]: `source` reads from the WebSocket
/// `from`, and `sink` writes to `to`.
async fn pump<DM, D, SM, SE, S, FE, F, Fut>(
    mut source: S,
    mut sink: D,
    mut callback: F,
    from: Arc<PumpPeer>,
    to: Arc<PumpPeer>,
) -> anyhow::Result<()>
where
    DM: TungsteniteCompatibleWebsocketMessage,
    D: Sink<DM> + Unpin,
    SM: TungsteniteCompatibleWebsocketMessage,
    S: Stream<Item = Result<SM, SE>> + Unpin,
    F: FnMut(tungstenite::Message) -> Fut,
    Fut: Future<Output = Result<tungstenite::Message, FE>>,
    anyhow::Error: From<D::Error> + From<SE> + From<FE>,
{
    // Each message travels with its size, which the writer counts out again, and
    // whether it is the close frame.
    // `backlog` is what bounds the channel.
    let (tx, mut rx) = mpsc::unbounded_channel::<(DM, usize, bool)>();
    let backlog = PumpBacklog::default();

    // Returns the source's error, if it failed, as a value: an `Err` would drop
    // the writer with messages still queued.
    let reader = async {
        // Dropped when the reader ends, which lets the writer finish.
        let tx = tx;
        let mut burst = 0;
        while let Some(msg) = source.next().await {
            let msg = match msg {
                Ok(msg) => msg.to_tungstenite_message(),
                Err(error) => return from.read_failed(error.into()),
            };
            if msg.is_close() {
                from.closed();
            }
            let is_ping = msg.is_ping();
            let msg = callback(msg).await?;

            let len = msg.len();
            backlog.add(len).await?;
            let is_close = msg.is_close();
            let msg = DM::from_tungstenite_message(msg);
            if tx.send((msg, len, is_close)).is_err() {
                anyhow::bail!("WebSocket pump writer half has gone away")
            }
            if is_ping {
                from.ping_read().await;
            }

            burst += 1;
            if burst == PUMP_READ_BURST {
                burst = 0;
                tokio::task::yield_now().await;
            }
        }
        from.closed();
        Ok::<_, anyhow::Error>(None)
    };

    let writer = async {
        loop {
            let (msg, len, is_close) = tokio::select! {
                biased;
                msg = rx.recv() => match msg {
                    Some(msg) => msg,
                    None => break,
                },
                () = to.flush.notified() => {
                    to.written(sink.flush()).await?;
                    continue;
                }
            };
            to.send(&mut sink, msg).await?;
            if is_close {
                to.state.send_modify(|state| state.close_passed_on = true);
            }
            backlog.remove(len);
        }
        Ok::<_, anyhow::Error>(())
    };

    let all = async {
        let (source_error, ()) = tokio::try_join!(reader, writer)?;
        if let Some(error) = source_error {
            return Err(error);
        }
        // Hanging up now could take back what the system still has to send: a
        // message that arrives after that resets the connection.
        to.reached(|state| state.read.is_some() || !state.close_passed_on)
            .await;
        Ok(())
    };
    tokio::select! {
        result = all => result,
        result = backlog.limit_the_end(&from) => result,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::time::Instant;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    use super::*;

    /// One direction on its own, between two WebSockets that never end.
    async fn pump_one<S, SE, D, F, Fut>(source: S, sink: D, callback: F) -> anyhow::Result<()>
    where
        S: Stream<Item = Result<tungstenite::Message, SE>> + Unpin,
        D: Sink<tungstenite::Message> + Unpin,
        F: FnMut(tungstenite::Message) -> Fut,
        Fut: Future<Output = anyhow::Result<tungstenite::Message>>,
        anyhow::Error: From<D::Error> + From<SE>,
    {
        pump(source, sink, callback, Arc::default(), Arc::default()).await
    }

    /// A source that fits the queue is read to its end however slow the sink is. A pump that
    /// waited for each send would read only a handful here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pump_drains_source_concurrently_with_slow_sink() {
        let drained = Arc::new(AtomicUsize::new(0));

        // 1000 source messages of 4 bytes each — comfortably below both
        // `PUMP_QUEUE_HIGH_WATER` and `PUMP_QUEUE_HIGH_WATER_BYTES`, so what is
        // under test is purely that a slow sink does not throttle the reader
        // while there is room. A pump that awaited the sink (or awaited
        // a queue slot) would drain only a handful in the window below.
        const N: u32 = 1000;
        const _: () = assert!(N as usize <= PUMP_QUEUE_HIGH_WATER);
        const _: () = assert!(N as usize * 4 <= PUMP_QUEUE_HIGH_WATER_BYTES);

        let drained_src = drained.clone();
        let source = futures::stream::iter(0..N)
            .inspect(move |_| {
                drained_src.fetch_add(1, Ordering::SeqCst);
            })
            .map(|i| {
                Ok::<_, anyhow::Error>(tungstenite::Message::Binary(
                    (i.to_le_bytes().to_vec()).into(),
                ))
            });

        // Sink: drained slowly (10ms per message). With N=1000, the sink
        // alone needs ≥10s to consume — far longer than our 2s observation
        // window. Source must still drain promptly.
        let (sink_tx, mut sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(1);
        tokio::spawn(async move {
            while let Some(_msg) = sink_rx.next().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let pump = pump_one(source, sink_tx, |msg| async move { anyhow::Ok(msg) });
        let handle = tokio::spawn(pump);

        // Within 2s, however busy the machine is, the reader should have drained the entire source
        // (1000 messages) into the queue, even though the sink will take ~10s
        // to actually consume them.
        for _ in 0..200 {
            if drained.load(Ordering::SeqCst) == N as usize {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let count = drained.load(Ordering::SeqCst);
        handle.abort();
        let _ = handle.await;

        assert_eq!(
            count as u32, N,
            "source must drain fully ({N} expected) regardless of sink speed; only {count} drained in 2s"
        );
    }

    /// Pumps `messages` to a sink that takes one every 10 ms. Checks that all
    /// arrive in order, and returns the most messages, and the most bytes, that
    /// were read and not yet delivered at one time.
    async fn pumped_to_a_slow_sink(messages: Vec<tungstenite::Message>) -> (usize, usize) {
        let held = Arc::new(std::sync::Mutex::new((0, 0)));
        let most = Arc::new(std::sync::Mutex::new((0, 0)));
        let (held_src, most_src) = (held.clone(), most.clone());
        let source = futures::stream::iter(messages.clone().into_iter().map(anyhow::Ok)).inspect(
            move |message| {
                let mut held = held_src.lock().unwrap();
                let mut most = most_src.lock().unwrap();
                held.0 += 1;
                held.1 += message.as_ref().unwrap().len();
                *most = (most.0.max(held.0), most.1.max(held.1));
            },
        );
        let (sink_tx, mut sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(0);
        let receiver = async {
            for (i, expected) in messages.iter().enumerate() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let message = sink_rx.next().await.expect("the pump ended early");
                assert!(message == *expected, "message {i} is not the one sent");
                let mut held = held.lock().unwrap();
                held.0 -= 1;
                held.1 -= message.len();
            }
            assert!(sink_rx.next().await.is_none(), "more than was sent");
        };
        let (result, ()) = tokio::join!(
            pump_one(source, sink_tx, |msg| async move { anyhow::Ok(msg) }),
            receiver
        );
        result.unwrap();
        let most = *most.lock().unwrap();
        most
    }

    /// Beside the queue: one message in the sink's own channel, and the one that
    /// waits for room.
    const BESIDE_THE_QUEUE: usize = 2;

    /// Small messages: the count is what stops the reading, and the slow sink
    /// still gets every message.
    #[tokio::test(start_paused = true)]
    async fn a_slow_sink_gets_everything_with_a_limited_count_waiting() {
        let (messages, _) = pumped_to_a_slow_sink(
            (0..PUMP_QUEUE_HIGH_WATER as u32 * 2)
                .map(numbered)
                .collect(),
        )
        .await;
        assert!(
            (PUMP_QUEUE_HIGH_WATER..=PUMP_QUEUE_HIGH_WATER + BESIDE_THE_QUEUE).contains(&messages),
            "{messages} messages were held at once"
        );
    }

    /// Messages of 1 MiB: the bytes are what stops the reading, long before the
    /// count would.
    #[tokio::test(start_paused = true)]
    async fn a_slow_sink_gets_everything_with_limited_bytes_waiting() {
        const MESSAGE_BYTES: usize = 1 << 20;
        // `Bytes` are shared by the clones, so this takes 100 MiB once.
        let messages = (0..100u32)
            .map(|i| tungstenite::Message::Binary(vec![i as u8; MESSAGE_BYTES].into()))
            .collect();
        let (_, bytes) = pumped_to_a_slow_sink(messages).await;
        assert!(
            (PUMP_QUEUE_HIGH_WATER_BYTES
                ..=PUMP_QUEUE_HIGH_WATER_BYTES + BESIDE_THE_QUEUE * MESSAGE_BYTES)
                .contains(&bytes),
            "{bytes} bytes were held at once"
        );
    }

    /// A message larger than the whole byte bound goes through, between others,
    /// and nothing is queued beside it.
    #[tokio::test(start_paused = true)]
    async fn a_message_larger_than_the_bound_goes_through() {
        const LARGE: usize = PUMP_QUEUE_HIGH_WATER_BYTES + (1 << 20);
        let large = || tungstenite::Message::Binary(vec![7u8; LARGE].into());
        let messages = vec![numbered(1), large(), large(), numbered(2)];
        let (count, bytes) =
            tokio::time::timeout(PUMP_STALL_LIMIT, pumped_to_a_slow_sink(messages))
                .await
                .expect("the large message waits forever");
        // The one being sent, and the one that waits for room.
        assert_eq!((count, bytes), (2, 2 * LARGE));
    }

    /// An endless source of small messages, and how many were read from it.
    fn endless_source() -> (
        impl Stream<Item = anyhow::Result<tungstenite::Message>> + Send + Unpin,
        Arc<AtomicUsize>,
    ) {
        let read = Arc::new(AtomicUsize::new(0));
        let counted = read.clone();
        let source = futures::stream::iter(0u32..).map(move |i| {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(numbered(i))
        });
        (source, read)
    }

    /// A sink that takes nothing ends the pump after the limit, not before. The
    /// limit runs from the last message it took: one that takes a message now
    /// and then goes on for much longer.
    #[tokio::test(start_paused = true)]
    async fn a_sink_that_takes_nothing_ends_the_pump_after_the_limit() {
        const TAKEN: u32 = 5;
        let pause = PUMP_STALL_LIMIT - Duration::from_secs(1);
        let (source, _) = endless_source();
        let (sink_tx, mut sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(0);
        let started = Instant::now();
        let receiver = async {
            for i in 0..TAKEN {
                tokio::time::sleep(pause).await;
                assert_eq!(sink_rx.next().await, Some(numbered(i)));
            }
            // Open, but not read any more.
            std::future::pending::<()>().await;
        };
        let error = tokio::select! {
            result = pump_one(source, sink_tx, |msg| async move { anyhow::Ok(msg) }) => {
                result.expect_err("the source never ends")
            }
            () = receiver => unreachable!(),
        };
        assert!(
            error
                .to_string()
                .contains("finished no message for 300 seconds"),
            "{error}"
        );
        let expected = pause * TAKEN + PUMP_STALL_LIMIT;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= expected && elapsed < expected + Duration::from_secs(1),
            "ended after {elapsed:?}, not {expected:?}"
        );
    }

    /// Aborting a pump whose reader waits for room, as a session's end does,
    /// drops the source and the sink at once.
    #[tokio::test(start_paused = true)]
    async fn aborting_a_pump_that_waits_for_room_ends_it_at_once() {
        let (source, read) = endless_source();
        let (sink_tx, sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(0);
        let pump = tokio::spawn(pump_one(
            source,
            sink_tx,
            |msg| async move { anyhow::Ok(msg) },
        ));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let read_while_waiting = read.load(Ordering::SeqCst);
        assert!(read_while_waiting >= PUMP_QUEUE_HIGH_WATER);
        assert!(!pump.is_finished(), "the pump does not wait for room");

        let aborted = Instant::now();
        pump.abort();
        assert!(pump.await.expect_err("aborted").is_cancelled());
        // Ends only once the sink is dropped.
        let delivered = sink_rx.count().await;
        assert_eq!(aborted.elapsed(), Duration::ZERO);
        assert!(delivered <= 1, "{delivered} messages after the abort");
        assert_eq!(read.load(Ordering::SeqCst), read_while_waiting);
        assert_eq!(Arc::strong_count(&read), 1, "the source is still held");
    }

    /// While the target takes nothing and the browser's direction waits for
    /// room, the target's messages, pings, pongs and close frame still arrive.
    #[tokio::test]
    async fn the_other_direction_goes_on_while_one_waits_for_room() {
        const PIPE_BYTES: usize = 1024;

        let (browser, browser_side) = tokio::io::duplex(PIPE_BYTES);
        let (target, target_side) = tokio::io::duplex(PIPE_BYTES);
        let browser = WebSocketStream::from_raw_socket(browser, Role::Client, None).await;
        let browser_side = WebSocketStream::from_raw_socket(browser_side, Role::Server, None).await;
        let mut target = WebSocketStream::from_raw_socket(target, Role::Server, None).await;
        let target_side = WebSocketStream::from_raw_socket(target_side, Role::Client, None).await;

        let (to_browser, from_browser) = browser_side.split();
        let (to_target, from_target) = target_side.split();
        let up = tokio::spawn(pump_one(from_browser, to_target, |msg| async move {
            anyhow::Ok(msg)
        }));
        let down = tokio::spawn(pump_one(from_target, to_browser, |msg| async move {
            anyhow::Ok(msg)
        }));

        let (mut browser_sink, mut browser_source) = browser.split();
        // Sends until nothing more is taken: the queue and both pipes are full.
        let mut sent = 0;
        while tokio::time::timeout(
            Duration::from_millis(500),
            browser_sink.send(numbered(sent)),
        )
        .await
        .is_ok_and(|result| {
            result.unwrap();
            true
        }) {
            sent += 1;
        }
        assert!(sent as usize >= PUMP_QUEUE_HIGH_WATER, "only {sent} sent");
        assert!(!up.is_finished(), "the waiting pump ended");

        for message in [
            tungstenite::Message::Ping(vec![1].into()),
            tungstenite::Message::Pong(vec![2].into()),
            numbered(3),
            tungstenite::Message::Close(None),
        ] {
            tokio::time::timeout(Duration::from_secs(10), target.send(message.clone()))
                .await
                .expect("the target cannot send")
                .unwrap();
            let received = tokio::time::timeout(Duration::from_secs(10), browser_source.next())
                .await
                .expect("the browser gets nothing")
                .unwrap()
                .unwrap();
            assert_eq!(received, message);
        }
        assert!(!up.is_finished(), "the waiting pump ended");

        // The target hangs up after its close frame, which ends its direction.
        drop(target);
        let _ = tokio::time::timeout(Duration::from_secs(10), down)
            .await
            .expect("the target's direction goes on after its close");
        up.abort();
    }

    /// Cancellation safety. `proxy_ws_inner` tears pumps down with
    /// `JoinHandle::abort()`, so aborting the pump must actually stop reading
    /// the peer and drop both WS halves. An implementation that `tokio::spawn`s
    /// its reader/writer detaches them: they keep running after the abort,
    /// holding the client socket open for as long as the peer keeps it alive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborting_the_pump_stops_both_halves() {
        let polled = Arc::new(AtomicUsize::new(0));

        // Endless source, one message per millisecond.
        let source = Box::pin(futures::stream::unfold(
            polled.clone(),
            |counter| async move {
                tokio::time::sleep(Duration::from_millis(1)).await;
                counter.fetch_add(1, Ordering::SeqCst);
                Some((
                    Ok::<_, anyhow::Error>(tungstenite::Message::Binary(vec![0u8].into())),
                    counter,
                ))
            },
        ));

        let (sink_tx, mut sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(1);
        let sink_dropped = Arc::new(AtomicBool::new(false));
        let sink_dropped_observer = sink_dropped.clone();
        tokio::spawn(async move {
            while sink_rx.next().await.is_some() {}
            sink_dropped_observer.store(true, Ordering::SeqCst);
        });

        let handle = tokio::spawn(pump_one(
            source,
            sink_tx,
            |msg| async move { anyhow::Ok(msg) },
        ));

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            polled.load(Ordering::SeqCst) > 0,
            "pump never started reading the source"
        );

        handle.abort();
        let _ = handle.await;
        let polled_at_abort = polled.load(Ordering::SeqCst);

        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            polled.load(Ordering::SeqCst),
            polled_at_abort,
            "reader half kept draining the source after the pump was aborted"
        );
        assert!(
            sink_dropped.load(Ordering::SeqCst),
            "sink half was not dropped when the pump was aborted"
        );
    }

    fn numbered(i: u32) -> tungstenite::Message {
        tungstenite::Message::Binary(i.to_le_bytes().to_vec().into())
    }

    /// A session's end aborts its pumps. Frames that were read but still queued
    /// at that moment are never delivered, even if the sink frees up later.
    #[tokio::test]
    async fn frames_queued_at_the_cut_are_not_delivered() {
        const N: u32 = 100;
        let read = Arc::new(AtomicUsize::new(0));
        let read_src = read.clone();
        // Stays open after its last frame, as a live connection does.
        let source = futures::stream::iter(0..N)
            .inspect(move |_| {
                read_src.fetch_add(1, Ordering::SeqCst);
            })
            .map(|i| Ok::<_, anyhow::Error>(numbered(i)))
            .chain(futures::stream::pending());
        // Stalled: it takes two messages (one of its own, one for its sender)
        // and no more until it is read.
        let (sink_tx, sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(1);

        let pump = tokio::spawn(pump_one(
            source,
            sink_tx,
            |msg| async move { anyhow::Ok(msg) },
        ));
        tokio::time::timeout(Duration::from_secs(10), async {
            while read.load(Ordering::SeqCst) < N as usize {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("every frame is read while the sink is stalled");

        pump.abort();
        assert!(pump.await.expect_err("aborted").is_cancelled());

        let delivered: Vec<_> = sink_rx.collect().await;
        assert!(
            delivered.len() <= 2,
            "only what the sink had already taken: {delivered:?}"
        );
    }

    /// Two peers that each write everything before they read anything, through
    /// connections that hold next to nothing: what one direction queues just fits.
    /// Pumps that stop reading while a send waits, or any sooner than the bound
    /// says, block both peers for good.
    #[tokio::test]
    async fn both_directions_full_do_not_deadlock() {
        const N: u32 = PUMP_QUEUE_HIGH_WATER as u32;
        // Half a message. Much less makes the test slow: each read costs the same.
        const PIPE_BYTES: usize = 512;

        fn message(i: u32) -> tungstenite::Message {
            tungstenite::Message::Binary(i.to_le_bytes().repeat(256).into())
        }

        async fn write_all_then_read(mut socket: WebSocketStream<tokio::io::DuplexStream>) {
            for i in 0..N {
                socket.send(message(i)).await.unwrap();
            }
            for i in 0..N {
                assert_eq!(socket.next().await.unwrap().unwrap(), message(i));
            }
        }

        let (browser, browser_side) = tokio::io::duplex(PIPE_BYTES);
        let (target, target_side) = tokio::io::duplex(PIPE_BYTES);
        let browser = WebSocketStream::from_raw_socket(browser, Role::Client, None).await;
        let browser_side = WebSocketStream::from_raw_socket(browser_side, Role::Server, None).await;
        let target = WebSocketStream::from_raw_socket(target, Role::Server, None).await;
        let target_side = WebSocketStream::from_raw_socket(target_side, Role::Client, None).await;

        let (to_browser, from_browser) = browser_side.split();
        let (to_target, from_target) = target_side.split();
        let up = tokio::spawn(pump_one(from_browser, to_target, |msg| async move {
            anyhow::Ok(msg)
        }));
        let down = tokio::spawn(pump_one(from_target, to_browser, |msg| async move {
            anyhow::Ok(msg)
        }));

        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(write_all_then_read(browser), write_all_then_read(target))
        })
        .await
        .expect("both peers get everything the other sent");

        up.abort();
        down.abort();
    }

    /// More frames than the queue holds, all ready at once, reach a free sink
    /// in order, with the close frame last.
    #[tokio::test(start_paused = true)]
    async fn a_burst_reaches_a_free_sink_in_order_with_the_close_frame_last() {
        let mut frames: Vec<_> = (0..PUMP_QUEUE_HIGH_WATER as u32 * 2)
            .map(numbered)
            .collect();
        frames.push(tungstenite::Message::Close(Some(
            tungstenite::protocol::CloseFrame {
                code: 4001u16.into(),
                reason: "done".into(),
            },
        )));
        let source = futures::stream::iter(frames.clone().into_iter().map(anyhow::Ok));
        let (sink_tx, sink_rx) = futures::channel::mpsc::unbounded::<tungstenite::Message>();

        pump_one(source, sink_tx, |msg| async move { anyhow::Ok(msg) })
            .await
            .unwrap();

        assert!(sink_rx.collect::<Vec<_>>().await == frames);
    }

    /// A peer that vanishes does not take back what it had sent: the frames read
    /// before the source failed are delivered, then the error is returned.
    #[tokio::test]
    async fn frames_read_before_the_source_failed_are_still_delivered() {
        let source = futures::stream::iter(
            (0..10)
                .map(|i| Ok(numbered(i)))
                .chain([Err(anyhow::anyhow!("peer reset"))]),
        );
        let (sink_tx, sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(1);

        let (result, delivered) = tokio::join!(
            pump_one(source, sink_tx, |msg| async move { anyhow::Ok(msg) }),
            sink_rx.collect::<Vec<_>>(),
        );

        assert_eq!(result.unwrap_err().to_string(), "peer reset");
        assert_eq!(delivered, (0..10).map(numbered).collect::<Vec<_>>());
    }

    /// Fails a test that is still running after 30 seconds of real time, which a
    /// paused clock does not see, or that waits for good.
    async fn with_time_limit<T>(test: impl Future<Output = T>) -> T {
        const LIMIT: Duration = Duration::from_secs(30);
        let started = std::time::Instant::now();
        let mut test = std::pin::pin!(test);
        let test = std::future::poll_fn(|cx| {
            assert!(started.elapsed() < LIMIT, "still running after 30 seconds");
            test.as_mut().poll(cx)
        });
        // Longer than every limit of the pumps, for a clock that is paused.
        tokio::time::timeout(PUMP_FINISH_LIMIT * 2, test)
            .await
            .expect("waits for good")
    }

    type FarEnd = WebSocketStream<tokio::io::DuplexStream>;

    /// A WebSocket over a connection that holds `bytes`: the far end, and the
    /// near one, whose role is `near`.
    async fn connection(bytes: usize, near: Role) -> (FarEnd, FarEnd) {
        let (far_io, near_io) = tokio::io::duplex(bytes);
        let far = match near {
            Role::Server => Role::Client,
            Role::Client => Role::Server,
        };
        (
            WebSocketStream::from_raw_socket(far_io, far, None).await,
            WebSocketStream::from_raw_socket(near_io, near, None).await,
        )
    }

    /// Both directions between two WebSockets until the first ends, as the
    /// callers run them.
    async fn pump_both(left: FarEnd, right: FarEnd) -> anyhow::Result<()> {
        let (there, back) = pump_websockets(
            left.split(),
            right.split(),
            |msg| async move { anyhow::Ok(msg) },
            |msg| async move { anyhow::Ok(msg) },
        );
        tokio::select! {
            result = there => result,
            result = back => result,
        }
    }

    fn close_frame() -> tungstenite::Message {
        tungstenite::Message::Close(Some(tungstenite::protocol::CloseFrame {
            code: 4001u16.into(),
            reason: "done".into(),
        }))
    }

    /// How a source ends after its last message.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum SourceEnd {
        /// Its close frame, and it waits for the answer.
        Close,
        /// Its close frame, and it hangs up.
        CloseAndHangUp,
        /// It hangs up without a close frame.
        HangUp,
    }

    /// A source sends `count` messages and ends. Its connection holds what the
    /// queue has no room for. Only then does the slow side act: it sends a ping
    /// and a message, now and after every `quiet_reads` messages it reads.
    /// Returns what it got and the pumps' result.
    async fn from_a_source_that_ends(
        source_role: Role,
        count: u32,
        end: SourceEnd,
        quiet_reads: usize,
    ) -> (Vec<tungstenite::Message>, anyhow::Result<()>) {
        let (slow_role, held) = match source_role {
            Role::Server => (Role::Client, 1 << 20),
            Role::Client => (Role::Server, 1 << 20),
        };
        let (mut source, source_side) = connection(held, source_role).await;
        let (mut slow, slow_side) = connection(64, slow_role).await;
        let pumps = tokio::spawn(pump_both(source_side, slow_side));

        for i in 0..count {
            source.send(numbered(i)).await.unwrap();
        }
        if end != SourceEnd::HangUp {
            source.send(close_frame()).await.unwrap();
        }
        let source = (end == SourceEnd::Close).then_some(source);
        // Everything that can be read is read: this clock stands still otherwise.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!pumps.is_finished(), "ended with messages waiting");

        let mut got = Vec::new();
        for read in 0.. {
            if read % quiet_reads == 0 {
                // Fails once the pumps have hung up.
                let _ = slow.send(tungstenite::Message::Ping(vec![1].into())).await;
                let _ = slow.send(tungstenite::Message::text("still here")).await;
            }
            match slow.next().await {
                Some(Ok(tungstenite::Message::Pong(_))) => {}
                Some(Ok(message)) => got.push(message),
                _ => break,
            }
        }
        let result = pumps.await.unwrap();
        drop(source);
        (got, result)
    }

    /// Asserts that everything the source sent arrives in order, its close frame
    /// last, whatever the slow side sends.
    async fn assert_all_arrives(near_role: Role, count: u32, end: SourceEnd, quiet_reads: usize) {
        let (got, _) = from_a_source_that_ends(near_role, count, end, quiet_reads).await;
        let case = format!("{near_role:?}, {count} messages, {end:?}");
        assert_eq!(got.len(), count as usize + 1, "{case}");
        let mut expected: Vec<_> = (0..count).map(numbered).collect();
        expected.push(close_frame());
        assert!(got == expected, "not what was sent: {case}");
    }

    /// Also when the close frame still waits behind a full queue, and when the
    /// source has hung up so that writing to it fails.
    #[tokio::test(start_paused = true)]
    async fn a_slow_side_that_sends_gets_everything_from_a_source_that_closed() {
        with_time_limit(async {
            for near_role in [Role::Client, Role::Server] {
                for count in [1000, PUMP_QUEUE_HIGH_WATER as u32 * 2] {
                    for end in [SourceEnd::Close, SourceEnd::CloseAndHangUp] {
                        assert_all_arrives(near_role, count, end, 8).await;
                    }
                }
            }
        })
        .await;
    }

    /// A slow side that sends a ping for each message it gets, the answers to its
    /// pings included, still gets the data between them.
    #[tokio::test(start_paused = true)]
    async fn answers_to_pings_do_not_hold_back_the_data() {
        const N: u32 = 200;
        with_time_limit(async {
            for near_role in [Role::Client, Role::Server] {
                let (mut source, source_side) = connection(1 << 20, Role::Client).await;
                let (slow, slow_side) = connection(64, near_role).await;
                let pumps = tokio::spawn(pump_both(source_side, slow_side));
                for i in 0..N {
                    source.send(numbered(i)).await.unwrap();
                }
                source.send(close_frame()).await.unwrap();

                // Its reading does not wait for its writing.
                let (mut to_pumps, mut from_pumps) = slow.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<()>();
                let pings = tokio::spawn(async move {
                    while rx.recv().await.is_some() {
                        let ping = tungstenite::Message::Ping(vec![1].into());
                        if to_pumps.send(ping).await.is_err() {
                            break;
                        }
                    }
                });
                let mut got = Vec::new();
                tx.send(()).unwrap();
                while let Some(Ok(message)) = from_pumps.next().await {
                    let _ = tx.send(());
                    if !message.is_pong() {
                        got.push(message);
                    }
                }
                drop(tx);
                pings.await.unwrap();
                pumps.await.unwrap().unwrap();
                let mut expected: Vec<_> = (0..N).map(numbered).collect();
                expected.push(close_frame());
                assert_eq!(got, expected, "{near_role:?}");
            }
        })
        .await;
    }

    /// A WebSocket with the limit holds no more than that of answers to pings that
    /// the far side does not read, and still sends the largest message beside a
    /// few of them.
    #[tokio::test]
    async fn a_websocket_with_the_write_limit_still_sends_the_largest_message() {
        const LARGEST: usize = 1 << 20;
        const PING_BYTES: usize = 125;
        let config = connected_websocket_config(Some(LARGEST));
        let limit = config.max_write_buffer_size;
        with_time_limit(async {
            for (pinged, fits) in [(limit / 4, true), (limit + (1 << 20), false)] {
                let (far_io, near_io) = tokio::io::duplex(1024);
                let mut near =
                    WebSocketStream::from_raw_socket(near_io, Role::Server, Some(config)).await;
                let far = WebSocketStream::from_raw_socket(far_io, Role::Client, None).await;
                let (mut to_near, mut from_near) = far.split();

                let pings = async {
                    for _ in 0..pinged / PING_BYTES {
                        let ping = tungstenite::Message::Ping(vec![0; PING_BYTES].into());
                        to_near.send(ping).await.unwrap();
                    }
                };
                let reads = async {
                    for _ in 0..pinged / PING_BYTES {
                        near.next().await.unwrap().unwrap();
                    }
                };
                tokio::join!(pings, reads);

                let largest = tungstenite::Message::Binary(vec![1; LARGEST].into());
                near.start_send_unpin(largest.clone())
                    .map_or_else(|_| assert!(!fits), |()| assert!(fits));
                if fits {
                    let read = async {
                        loop {
                            let message = from_near.next().await.unwrap().unwrap();
                            if !message.is_pong() {
                                break message;
                            }
                        }
                    };
                    let (sent, read) = tokio::join!(near.flush(), read);
                    sent.unwrap();
                    assert!(read == largest);
                }
            }
        })
        .await;
    }

    /// Both sides hold a limited amount unsent, whether or not messages have a
    /// limit of their own.
    #[test]
    fn both_sides_have_a_limit_on_what_waits_unsent() {
        for (message_limit, mib) in [(None, 65), (Some(8 << 20), 9)] {
            let served = served_websocket_config(message_limit);
            let connected = connected_websocket_config(message_limit);
            assert_eq!(served.max_write_buffer_size, mib << 20);
            assert_eq!(connected.max_write_buffer_size, mib << 20);
        }
    }

    #[test]
    fn the_default_message_limit_is_the_librarys() {
        assert_eq!(
            tungstenite::protocol::WebSocketConfig::default().max_message_size,
            Some(DEFAULT_MESSAGE_LIMIT)
        );
        assert_eq!(
            poem::web::websocket::WebSocketConfig::default().max_message_size,
            Some(DEFAULT_MESSAGE_LIMIT)
        );
    }

    /// A side that sends pings and reads nothing is not read from on and on, also
    /// while nothing else is sent to it, not even the other side's answers: its
    /// own answers would pile up.
    #[tokio::test(start_paused = true)]
    async fn answers_to_pings_that_are_not_taken_do_not_pile_up() {
        const PAUSES: u32 = 10;
        with_time_limit(async {
            let (to_other, _other) = futures::channel::mpsc::unbounded::<tungstenite::Message>();
            let (mut slow, slow_side) = connection(64, Role::Server).await;
            let (there, back) = pump_websockets(
                slow_side.split(),
                (to_other, silent()),
                |msg| async move { anyhow::Ok(msg) },
                |msg| async move { anyhow::Ok(msg) },
            );
            let pumps = tokio::spawn(async move {
                tokio::select! {
                    result = there => result,
                    result = back => result,
                }
            });

            let ping = || tungstenite::Message::Ping(vec![0; 100].into());
            let mut sent = 0;
            let _ = tokio::time::timeout(PUMP_PING_PAUSE * PAUSES, async {
                while sent < 10_000 && slow.send(ping()).await.is_ok() {
                    sent += 1;
                }
            })
            .await;
            let most = PUMP_PINGS_PER_SEND * (PAUSES as usize + 2);
            assert!(sent <= most, "{sent} pings were read, not {most} at most");
            assert!(!pumps.is_finished());
            pumps.abort();
        })
        .await;
    }

    /// A side that sends many pings and reads the answers is not held up, though
    /// the other side sends nothing, not even answers of its own.
    #[tokio::test(start_paused = true)]
    async fn pings_whose_answers_are_taken_do_not_pause_reading() {
        const N: usize = PUMP_PINGS_PER_SEND * 10;
        with_time_limit(async {
            let (to_other, mut other) = futures::channel::mpsc::unbounded::<tungstenite::Message>();
            let (side, near) = connection(1024, Role::Server).await;
            let (there, back) = pump_websockets(
                near.split(),
                (to_other, silent()),
                |msg| async move { anyhow::Ok(msg) },
                |msg| async move { anyhow::Ok(msg) },
            );
            let (mut to_pumps, mut from_pumps) = side.split();
            let started = Instant::now();
            let pings = async {
                for _ in 0..N {
                    let ping = tungstenite::Message::Ping(vec![1].into());
                    to_pumps.send(ping).await.unwrap();
                }
                let last = tungstenite::Message::text("last");
                to_pumps.send(last).await.unwrap();
            };
            let answers = async { while from_pumps.next().await.is_some() {} };
            let last = async { while other.next().await.unwrap().is_ping() {} };
            tokio::select! {
                () = answers => panic!("hung up"),
                _ = there => panic!("ended"),
                _ = back => panic!("ended"),
                _ = async { tokio::join!(pings, last) } => {}
            }
            assert_eq!(started.elapsed().as_secs(), 0);
        })
        .await;
    }

    /// Reading goes on when one send has finished, also when the next begins at
    /// once and does not finish.
    #[tokio::test(start_paused = true)]
    async fn the_pause_for_pings_ends_with_the_first_send_that_finishes() {
        with_time_limit(async {
            let peer = PumpPeer::default();
            let sends = async {
                let first = async {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    anyhow::Ok(())
                };
                peer.written(first).await.unwrap();
                peer.written(std::future::pending::<anyhow::Result<()>>())
                    .await
                    .unwrap();
            };
            let pings = async {
                let started = Instant::now();
                for _ in 0..PUMP_PINGS_PER_SEND {
                    peer.ping_read().await;
                }
                started.elapsed().as_secs()
            };
            tokio::select! {
                () = sends => unreachable!(),
                paused = pings => assert_eq!(paused, 1),
            }
        })
        .await;
    }

    /// A source whose connection broke is not waited for once writing to it has
    /// failed too: that is a real failure, and ends both directions at once. The
    /// slow side then gets no more than what was already on its way.
    #[tokio::test(start_paused = true)]
    async fn a_broken_source_ends_the_pumps_when_the_slow_side_sends() {
        const N: u32 = 1000;
        let (got, result) = with_time_limit(from_a_source_that_ends(
            Role::Client,
            N,
            SourceEnd::HangUp,
            8,
        ))
        .await;
        assert!(result.is_err());
        assert!(got.len() < 100, "{} messages after the failure", got.len());
    }

    /// The same when writing fails first, and reading then ends without a close
    /// frame: the error is the write's.
    #[tokio::test]
    async fn a_failed_write_ends_the_pumps_once_reading_fails() {
        let from = Arc::new(PumpPeer::default());
        from.write_failed(anyhow::anyhow!("write")).unwrap();
        let error = from.read_failed(anyhow::anyhow!("read")).unwrap_err();
        assert_eq!(error.to_string(), "write");
    }

    /// The pumps hang up only once the slow side has answered the close frame:
    /// what it sends to a connection that is closed already would reset it, with
    /// the last data still on its way.
    #[tokio::test(start_paused = true)]
    async fn the_pumps_wait_for_the_answer_to_the_close_frame() {
        with_time_limit(async {
            let (mut source, source_side) = connection(1024, Role::Client).await;
            let (mut slow, slow_side) = connection(1024, Role::Server).await;
            let mut pumps = tokio::spawn(pump_both(source_side, slow_side));
            source.send(close_frame()).await.unwrap();
            while let Some(Ok(_)) = source.next().await {}
            drop(source);
            tokio::time::timeout(PUMP_LAST_WAIT / 2, &mut pumps)
                .await
                .expect_err("the pumps hung up");
            assert_eq!(slow.next().await.unwrap().unwrap(), close_frame());
            assert!(slow.next().await.is_none());
            let answered = Instant::now();
            pumps.await.unwrap().unwrap();
            assert_eq!(answered.elapsed().as_secs(), 0);
        })
        .await;
    }

    fn silent() -> futures::stream::Pending<anyhow::Result<tungstenite::Message>> {
        futures::stream::pending()
    }

    /// Runs both directions between a source that sends `messages` and stays
    /// connected, silent, and a side that sends nothing and takes one message
    /// after each `pause`, or never. Returns their result, how long they ran, and
    /// how many messages were taken.
    async fn to_a_side_that_vanishes(
        messages: Vec<tungstenite::Message>,
        pause: Option<Duration>,
    ) -> (anyhow::Result<()>, Duration, usize) {
        let source = futures::stream::iter(messages.into_iter().map(anyhow::Ok)).chain(silent());
        let (to_source, _source) = futures::channel::mpsc::unbounded::<tungstenite::Message>();
        let (to_slow, mut slow) = futures::channel::mpsc::channel::<tungstenite::Message>(0);
        let (there, back) = pump_websockets(
            (to_source, source),
            (to_slow, silent()),
            |msg| async move { anyhow::Ok(msg) },
            |msg| async move { anyhow::Ok(msg) },
        );
        let started = Instant::now();
        let mut taken = 0;
        let taking = async {
            while let Some(pause) = pause {
                tokio::time::sleep(pause).await;
                if slow.next().await.is_none() {
                    break;
                }
                taken += 1;
            }
            std::future::pending::<()>().await;
        };
        let result = tokio::time::timeout(PUMP_FINISH_LIMIT * 2, async {
            tokio::select! {
                result = there => result,
                result = back => result,
                () = taking => unreachable!(),
            }
        })
        .await
        .expect("held for ever");
        (result, started.elapsed(), taken)
    }

    /// After the source's close, a side that takes nothing more is given up after
    /// the stall limit, one that takes a message now and then after the limit for
    /// all, and one that took everything and only does not answer the close frame
    /// after a much shorter one.
    #[tokio::test(start_paused = true)]
    async fn a_side_that_vanishes_does_not_hold_the_pumps() {
        with_time_limit(async {
            let messages = || {
                let mut messages: Vec<_> = (0..100).map(numbered).collect();
                messages.push(close_frame());
                messages
            };
            let (result, elapsed, _) = to_a_side_that_vanishes(messages(), None).await;
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("finished no message for 300 seconds"),
                "{error}"
            );
            assert_eq!(elapsed.as_secs(), PUMP_STALL_LIMIT.as_secs());

            let pause = PUMP_STALL_LIMIT - Duration::from_secs(1);
            let (result, elapsed, taken) = to_a_side_that_vanishes(messages(), Some(pause)).await;
            let error = result.unwrap_err().to_string();
            assert!(error.contains("within 3600 seconds"), "{error}");
            assert_eq!(elapsed.as_secs(), PUMP_FINISH_LIMIT.as_secs());
            assert_eq!(taken, 12);

            let all = Some(Duration::from_millis(1));
            let (result, elapsed, taken) = to_a_side_that_vanishes(messages(), all).await;
            result.unwrap();
            assert_eq!(elapsed.as_secs(), PUMP_LAST_WAIT.as_secs());
            assert_eq!(taken, 101);
        })
        .await;
    }

    /// A WebSocket that cannot be written to and stays silent has failed.
    #[tokio::test(start_paused = true)]
    async fn a_websocket_that_fails_only_on_writing_ends_the_pumps() {
        with_time_limit(async {
            let (broken, _) = futures::channel::mpsc::unbounded::<tungstenite::Message>();
            let (to_sender, _sender) = futures::channel::mpsc::unbounded::<tungstenite::Message>();
            let sender = futures::stream::iter([anyhow::Ok(numbered(1))]).chain(silent());
            let (there, back) = pump_websockets(
                (broken, silent()),
                (to_sender, sender),
                |msg| async move { anyhow::Ok(msg) },
                |msg| async move { anyhow::Ok(msg) },
            );
            let started = Instant::now();
            let result = tokio::time::timeout(PUMP_FINISH_LIMIT, async {
                tokio::select! { result = there => result, result = back => result }
            })
            .await
            .expect("held for ever");
            assert!(result.is_err());
            assert_eq!(started.elapsed(), PUMP_LAST_WAIT);
        })
        .await;
    }
}
