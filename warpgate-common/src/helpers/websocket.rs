use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::{Sink, SinkExt, Stream, StreamExt};
use poem::web::websocket::Message;
use tokio::sync::{Notify, mpsc};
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

/// Upper bound on what waits in [`pump_websocket`], in messages.
pub const PUMP_QUEUE_HIGH_WATER: usize = 4096;

/// Upper bound on what waits in [`pump_websocket`], in payload bytes. A message
/// count alone does not bound memory: tungstenite accepts messages of up to
/// 64 MiB. A message larger than this waits until it is the only one.
pub const PUMP_QUEUE_HIGH_WATER_BYTES: usize = 32 << 20;

/// How long [`pump_websocket`] waits for room while the sink finishes no
/// message at all. Only whole messages can be seen to be taken, so this also
/// has to be enough for the largest one on a slow connection.
pub const PUMP_STALL_LIMIT: Duration = Duration::from_secs(300);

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
    sent: Notify,
}

impl PumpBacklog {
    /// Counts a message of `len` bytes in, once there is room for it. Fails when
    /// the sink finishes no message for [`PUMP_STALL_LIMIT`].
    async fn add(&self, len: usize) -> anyhow::Result<()> {
        while !self.has_room(len) {
            tokio::time::timeout(PUMP_STALL_LIMIT, self.sent.notified())
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "the receiver of a WebSocket finished no message for {} seconds while {} messages ({} bytes) waited for it",
                        PUMP_STALL_LIMIT.as_secs(),
                        self.messages.load(Ordering::Acquire),
                        self.bytes.load(Ordering::Acquire),
                    )
                })?;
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

    /// Counts a message of `len` bytes out, once the sink has taken it whole.
    fn remove(&self, len: usize) {
        self.messages.fetch_sub(1, Ordering::AcqRel);
        self.bytes.fetch_sub(len, Ordering::AcqRel);
        self.sent.notify_one();
    }
}

/// Passes one direction of a WebSocket on, from `source` through `callback` to
/// `sink`, until the source ends.
///
/// Reading does not wait for each send: a reader half fills a bounded queue and
/// a writer half empties it. If a stalled send stopped the reading at once, two
/// peers that both write before they read would block each other, with both
/// sockets still open.
///
/// - A sink that falls [`PUMP_QUEUE_HIGH_WATER`] messages or
///   [`PUMP_QUEUE_HIGH_WATER_BYTES`] behind stops the reading until there is
///   room, which slows the sender down. If it finishes no message for
///   [`PUMP_STALL_LIMIT`] in that time, the pump fails. The message that waits
///   for room comes on top of the bounds.
/// - Each direction has a pump and a queue of its own: while one waits, the
///   other goes on, its pings, pongs and close frame included.
/// - `callback` is awaited before its message is queued, so nothing reaches the
///   sink before its callback has succeeded. A slow callback slows the reading.
/// - Messages, the close frame included, leave in the order they came.
/// - When the source ends or fails, what is queued is still sent first. A
///   failed callback or a failed sink ends the pump at once.
/// - Both halves run inside this future, not in tasks of their own: dropping it
///   (or aborting its task) drops the queue unsent, the source and the sink,
///   also while the reader waits for room.
pub async fn pump_websocket<
    DM: TungsteniteCompatibleWebsocketMessage + Send,
    D: Sink<DM> + Send + Unpin,
    SM: TungsteniteCompatibleWebsocketMessage + Send,
    SE: Send,
    S: Stream<Item = Result<SM, SE>> + Send + Unpin,
    FE: Send,
    F: FnMut(tungstenite::Message) -> Fut,
    Fut: Future<Output = Result<tungstenite::Message, FE>> + Send,
>(
    mut source: S,
    mut sink: D,
    mut callback: F,
) -> anyhow::Result<()>
where
    anyhow::Error: From<D::Error> + From<SE> + From<FE>,
{
    // Each message travels with its size, which the writer counts out again.
    // `backlog` is what bounds the channel.
    let (tx, mut rx) = mpsc::unbounded_channel::<(DM, usize)>();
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
                Err(error) => return Ok(Some(anyhow::Error::from(error))),
            };
            let msg = callback(msg).await?;

            let len = msg.len();
            backlog.add(len).await?;
            if tx.send((DM::from_tungstenite_message(msg), len)).is_err() {
                anyhow::bail!("WebSocket pump writer half has gone away")
            }

            burst += 1;
            if burst == PUMP_READ_BURST {
                burst = 0;
                tokio::task::yield_now().await;
            }
        }
        Ok::<_, anyhow::Error>(None)
    };

    let writer = async {
        while let Some((msg, len)) = rx.recv().await {
            sink.send(msg).await?;
            backlog.remove(len);
        }
        Ok::<_, anyhow::Error>(())
    };

    let (source_error, ()) = tokio::try_join!(reader, writer)?;
    source_error.map_or(Ok(()), Err)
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
        // alone needs ≥10s to consume — far longer than our 100ms observation
        // window. Source must still drain promptly.
        let (sink_tx, mut sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(1);
        tokio::spawn(async move {
            while let Some(_msg) = sink_rx.next().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let pump = pump_websocket(source, sink_tx, |msg| async move { anyhow::Ok(msg) });
        let handle = tokio::spawn(pump);

        // Within 100ms, the reader should have drained the entire source
        // (1000 messages) into the queue, even though the sink will take ~10s
        // to actually consume them.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let count = drained.load(Ordering::SeqCst);
        handle.abort();
        let _ = handle.await;

        assert_eq!(
            count as u32, N,
            "source must drain fully ({N} expected) regardless of sink speed; only {count} drained in 100ms"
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
            pump_websocket(source, sink_tx, |msg| async move { anyhow::Ok(msg) }),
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
        let (_, bytes) = tokio::time::timeout(PUMP_STALL_LIMIT, pumped_to_a_slow_sink(messages))
            .await
            .expect("the large message waits forever");
        assert!(bytes <= 2 * LARGE + 4, "{bytes} bytes were held at once");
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
            result = pump_websocket(source, sink_tx, |msg| async move { anyhow::Ok(msg) }) => {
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
        let pump = tokio::spawn(pump_websocket(source, sink_tx, |msg| async move {
            anyhow::Ok(msg)
        }));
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
        let up = tokio::spawn(pump_websocket(from_browser, to_target, |msg| async move {
            anyhow::Ok(msg)
        }));
        let down = tokio::spawn(pump_websocket(from_target, to_browser, |msg| async move {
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

        let handle = tokio::spawn(pump_websocket(source, sink_tx, |msg| async move {
            anyhow::Ok(msg)
        }));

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

        let pump = tokio::spawn(pump_websocket(source, sink_tx, |msg| async move {
            anyhow::Ok(msg)
        }));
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
    /// connections that hold far less than that. Pumps that stop reading while
    /// a send waits block both peers for good.
    #[tokio::test]
    async fn both_directions_full_do_not_deadlock() {
        const N: u32 = 500;
        const PIPE_BYTES: usize = 1024;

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
        let up = tokio::spawn(pump_websocket(from_browser, to_target, |msg| async move {
            anyhow::Ok(msg)
        }));
        let down = tokio::spawn(pump_websocket(from_target, to_browser, |msg| async move {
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
    #[tokio::test]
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

        pump_websocket(source, sink_tx, |msg| async move { anyhow::Ok(msg) })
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
            pump_websocket(source, sink_tx, |msg| async move { anyhow::Ok(msg) }),
            sink_rx.collect::<Vec<_>>(),
        );

        assert_eq!(result.unwrap_err().to_string(), "peer reset");
        assert_eq!(delivered, (0..10).map(numbered).collect::<Vec<_>>());
    }
}
