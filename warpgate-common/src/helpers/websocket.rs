use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures::{Sink, SinkExt, Stream, StreamExt};
use poem::web::websocket::Message;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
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

/// Upper bound on [`pump_websocket`]'s queue, in messages.
pub const PUMP_QUEUE_HIGH_WATER: usize = 4096;

/// Upper bound on [`pump_websocket`]'s queue, in payload bytes. A message
/// count alone does not bound memory: tungstenite accepts messages of up to
/// 64 MiB.
pub const PUMP_QUEUE_HIGH_WATER_BYTES: usize = 32 << 20;

/// How many messages the reader takes before it lets the writer run. One read
/// from the socket can hold thousands of small frames, all ready at once;
/// without a pause they would reach the queue's bound while the sink is free.
const PUMP_READ_BURST: usize = 32;

/// Passes one direction of a WebSocket on, from `source` through `callback` to
/// `sink`, until the source ends.
///
/// Reading does not wait for writing: a reader half fills a bounded queue and a
/// writer half empties it. If a stalled send stopped the reading, two peers
/// that both write before they read would block each other for good, with both
/// sockets still open.
///
/// - The queue holds what the sink has not taken yet, not a running total, so a
///   slow sink that keeps up on average never reaches a bound. One that falls
///   [`PUMP_QUEUE_HIGH_WATER`] messages or [`PUMP_QUEUE_HIGH_WATER_BYTES`]
///   behind fails the pump.
/// - `callback` is awaited before its message is queued, so nothing reaches the
///   sink before its callback has succeeded. A slow callback slows the reading.
/// - Messages, the close frame included, leave in the order they came.
/// - When the source ends or fails, what is queued is still sent first. A
///   failed callback, a full queue or a failed sink ends the pump at once.
/// - Both halves run inside this future, not in tasks of their own: dropping it
///   (or aborting its task) drops the queue unsent, the source and the sink.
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
    // Each message travels with its size, which the writer gives back.
    let (tx, mut rx) = mpsc::channel::<(DM, usize)>(PUMP_QUEUE_HIGH_WATER);
    let queued_bytes = AtomicUsize::new(0);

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
            if queued_bytes.fetch_add(len, Ordering::AcqRel) + len > PUMP_QUEUE_HIGH_WATER_BYTES {
                anyhow::bail!(
                    "WebSocket pump queue exceeded its high-water mark of {PUMP_QUEUE_HIGH_WATER_BYTES} bytes; peer is outrunning a stalled sink"
                );
            }
            match tx.try_send((DM::from_tungstenite_message(msg), len)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => anyhow::bail!(
                    "WebSocket pump queue exceeded its high-water mark of {PUMP_QUEUE_HIGH_WATER} messages; peer is outrunning a stalled sink"
                ),
                Err(TrySendError::Closed(_)) => {
                    anyhow::bail!("WebSocket pump writer half has gone away")
                }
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
            queued_bytes.fetch_sub(len, Ordering::AcqRel);
            sink.send(msg).await?;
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

    use super::*;

    /// The source is read to its end however slow the sink is. A pump that
    /// waited for each send would read only a handful here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pump_drains_source_concurrently_with_slow_sink() {
        let drained = Arc::new(AtomicUsize::new(0));

        // 1000 source messages of 4 bytes each — comfortably below both
        // `PUMP_QUEUE_HIGH_WATER` and `PUMP_QUEUE_HIGH_WATER_BYTES`, so neither
        // bound can fire and what is under test is purely that a slow sink
        // never throttles the reader. A pump that awaited the sink (or awaited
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

    /// The queue is bounded by message count. A peer that runs further than
    /// `PUMP_QUEUE_HIGH_WATER` ahead of a stalled sink has its pump failed
    /// rather than being buffered, so an untrusted client on one end of a
    /// multi-tenant gateway cannot grow an unbounded heap queue inside it.
    ///
    /// The messages here are 8 bytes, so the byte bound cannot fire: this
    /// pins the count bound specifically.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pump_fails_when_the_queue_high_water_mark_is_exceeded() {
        let source = futures::stream::iter(0..(PUMP_QUEUE_HIGH_WATER + 64)).map(|i| {
            Ok::<_, anyhow::Error>(tungstenite::Message::Binary(
                (i.to_le_bytes().to_vec()).into(),
            ))
        });

        // A sink that is never drained. `_sink_rx` is held alive on purpose: a
        // dropped receiver would fail the pump for the wrong reason.
        let (sink_tx, _sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(1);

        let error = pump_websocket(source, sink_tx, |msg| async move { anyhow::Ok(msg) })
            .await
            .expect_err("pump must fail rather than buffer without bound");

        assert!(
            error.to_string().contains(&format!(
                "high-water mark of {PUMP_QUEUE_HIGH_WATER} messages"
            )),
            "expected the message-count bound to fire, got: {error}"
        );
    }

    /// A message count is not a memory bound: tungstenite accepts 16 MiB
    /// frames, so `PUMP_QUEUE_HIGH_WATER` messages can be gigabytes of heap.
    /// A peer feeding large messages at a stalled sink must therefore trip the
    /// *byte* bound while the count bound is still far away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pump_fails_on_the_byte_high_water_mark_before_the_count_mark() {
        const MESSAGE_BYTES: usize = 1 << 20;
        // Enough messages to reach the count bound if the byte bound did not
        // exist; `stream::iter` is lazy, so only those actually pulled are
        // allocated.
        const N: usize = PUMP_QUEUE_HIGH_WATER;
        const BUDGET: usize = PUMP_QUEUE_HIGH_WATER_BYTES / MESSAGE_BYTES;
        const _: () = assert!(BUDGET < N);

        let produced = Arc::new(AtomicUsize::new(0));
        let produced_src = produced.clone();
        let source = futures::stream::iter(0..N)
            .inspect(move |_| {
                produced_src.fetch_add(1, Ordering::SeqCst);
            })
            .map(|_| {
                Ok::<_, anyhow::Error>(tungstenite::Message::Binary(
                    vec![0u8; MESSAGE_BYTES].into(),
                ))
            });

        // A sink that is never drained. `_sink_rx` is held alive on purpose: a
        // dropped receiver would fail the pump for the wrong reason.
        let (sink_tx, _sink_rx) = futures::channel::mpsc::channel::<tungstenite::Message>(1);

        let error = pump_websocket(source, sink_tx, |msg| async move { anyhow::Ok(msg) })
            .await
            .expect_err("pump must fail rather than buffer without bound");

        assert!(
            error.to_string().contains(&format!(
                "high-water mark of {PUMP_QUEUE_HIGH_WATER_BYTES} bytes"
            )),
            "expected the byte bound to fire, got: {error}"
        );

        // The point of the byte bound: it fires while the count bound is still
        // orders of magnitude away. The slack covers the handful of messages
        // the writer has already taken off the queue into the sink's own
        // buffer by the time the reader trips.
        let produced = produced.load(Ordering::SeqCst);
        assert!(
            produced < N,
            "byte bound must fire before the count bound; {produced} of {N} messages drained"
        );
        assert!(
            produced <= BUDGET + 8,
            "queued {produced} messages of {MESSAGE_BYTES} B — more than the byte bound allows"
        );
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
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::protocol::Role;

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
