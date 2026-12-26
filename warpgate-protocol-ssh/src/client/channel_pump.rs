use std::future::Future;
use std::ops::ControlFlow;

use bytes::Bytes;
use tokio::sync::mpsc::{Sender, UnboundedReceiver};
use tokio_util::sync::CancellationToken;

use super::error::SshClientError;
use crate::{ChannelOperation, RCEvent};

/// The most target output one event toward the client carries. The event
/// queue counts events, not bytes, and russh joins waiting channel data into
/// messages of up to 2 MiB; in pieces this size a full queue holds at most
/// its capacity times 32 KiB.
pub(super) const TARGET_OUTPUT_PIECE: usize = 32 * 1024;

/// Splits target output into pieces of at most [`TARGET_OUTPUT_PIECE`]
/// bytes, in order, sharing `data`'s buffer rather than copying it.
pub(super) fn output_pieces(mut data: Bytes) -> impl Iterator<Item = Bytes> {
    std::iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        let len = data.len().min(TARGET_OUTPUT_PIECE);
        Some(data.split_to(len))
    })
}

/// Queues target output toward the client as one event per piece, waiting
/// for room in the queue before each piece.
pub(super) async fn send_output(
    events_tx: &Sender<RCEvent>,
    data: Bytes,
    event: impl Fn(Bytes) -> RCEvent,
) -> Result<(), SshClientError> {
    for piece in output_pieces(data) {
        events_tx
            .send(event(piece))
            .await
            .map_err(|_| SshClientError::MpscError)?;
    }
    Ok(())
}

/// The target-bound half of a channel.
pub(super) trait TargetWriter: Send + Sync {
    /// Applies one operation. A write waits for the target's window, so this
    /// can take as long as the target takes to read. `Break` ends the channel.
    fn apply(
        &self,
        operation: ChannelOperation,
    ) -> impl Future<Output = Result<ControlFlow<()>, SshClientError>> + Send;
}

/// Applies the client's operations to the target in the order they arrived,
/// until the channel is closed.
async fn forward_operations<W: TargetWriter>(
    writer: &W,
    ops_rx: &mut UnboundedReceiver<ChannelOperation>,
) -> Result<(), SshClientError> {
    while let Some(operation) = ops_rx.recv().await {
        if writer.apply(operation).await?.is_break() {
            break;
        }
    }
    Ok(())
}

/// Runs a channel's two directions side by side: the client's operations
/// towards the target, and `target_events`, which reads what the target sends.
///
/// They must not share one loop. A write to the target waits for the target's
/// window, and a target such as `cat` stops reading its input while its output
/// is not being read; a loop that is parked in that write never reads the
/// output, so neither side moves. Ends when either direction ends, or as soon
/// as `abort` is cancelled, whatever input is still waiting to be written.
pub(super) async fn pump<W, R>(
    writer: &W,
    ops_rx: &mut UnboundedReceiver<ChannelOperation>,
    abort: &CancellationToken,
    target_events: R,
) -> Result<(), SshClientError>
where
    W: TargetWriter,
    R: Future<Output = Result<(), SshClientError>>,
{
    // The abort is checked first, at every turn: a channel aborted before it
    // started must not apply its first operation (its exec, say) either.
    tokio::select! {
        biased;
        () = abort.cancelled() => Ok(()),
        result = forward_operations(writer, ops_rx) => result,
        result = target_events => result,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::sync::{Notify, mpsc};

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);
    const CHUNKS: usize = 50;

    /// A target that takes no input until its output has been read, like `cat`
    /// whose stdout pipe is full: every write waits on `reads_done`.
    struct StalledTarget {
        reads_done: Arc<Notify>,
        written: Mutex<Vec<String>>,
    }

    impl TargetWriter for StalledTarget {
        async fn apply(
            &self,
            operation: ChannelOperation,
        ) -> Result<ControlFlow<()>, SshClientError> {
            let entry = match operation {
                ChannelOperation::Data(data) => {
                    self.reads_done.notified().await;
                    self.reads_done.notify_one();
                    format!("data:{}", String::from_utf8_lossy(&data))
                }
                ChannelOperation::Eof => "eof".to_string(),
                ChannelOperation::Close => return Ok(ControlFlow::Break(())),
                other => format!("{other:?}"),
            };
            self.written.lock().unwrap().push(entry);
            Ok(ControlFlow::Continue(()))
        }
    }

    fn stalled_target() -> (Arc<StalledTarget>, Arc<Notify>) {
        let reads_done = Arc::new(Notify::new());
        let target = Arc::new(StalledTarget {
            reads_done: reads_done.clone(),
            written: Mutex::new(Vec::new()),
        });
        (target, reads_done)
    }

    /// The target's output, already queued, read through a queue that holds
    /// one chunk at a time. Returns how many chunks it read.
    async fn read_output(mut output: mpsc::Receiver<Bytes>) -> usize {
        let mut read = 0;
        while output.recv().await.is_some() {
            read += 1;
        }
        read
    }

    fn data(bytes: &'static [u8]) -> ChannelOperation {
        ChannelOperation::Data(Bytes::from_static(bytes))
    }

    fn queued_output() -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(CHUNKS);
        for _ in 0..CHUNKS {
            tx.try_send(Bytes::from_static(b"output")).unwrap();
        }
        rx
    }

    /// The target's output is drained while the client's input waits to be
    /// written, and the input then goes through, in order, with its EOF.
    #[tokio::test]
    async fn target_output_drains_while_client_input_waits_to_be_written() {
        let (target, reads_done) = stalled_target();
        let (ops_tx, mut ops_rx) = mpsc::unbounded_channel();
        ops_tx.send(data(b"a")).unwrap();
        ops_tx.send(data(b"b")).unwrap();
        ops_tx.send(ChannelOperation::Eof).unwrap();
        ops_tx.send(ChannelOperation::Close).unwrap();

        let events = async {
            let read = read_output(queued_output()).await;
            assert_eq!(read, CHUNKS);
            reads_done.notify_one();
            // The target keeps the channel open until the client closes it.
            std::future::pending::<Result<(), SshClientError>>().await
        };

        tokio::time::timeout(
            TIMEOUT,
            pump(&*target, &mut ops_rx, &CancellationToken::new(), events),
        )
        .await
        .expect("the channel stalled: output was not read while input waited")
        .unwrap();

        let written = target.written.lock().unwrap();
        assert_eq!(*written, ["data:a", "data:b", "eof"]);
    }

    /// The target closing its channel ends the pump even though a write to it
    /// never completes.
    #[tokio::test]
    async fn target_closing_ends_the_channel_while_input_waits_to_be_written() {
        let (target, _reads_done) = stalled_target();
        let (ops_tx, mut ops_rx) = mpsc::unbounded_channel();
        ops_tx.send(data(b"a")).unwrap();

        let events = async {
            read_output(queued_output()).await;
            Ok(())
        };

        tokio::time::timeout(
            TIMEOUT,
            pump(&*target, &mut ops_rx, &CancellationToken::new(), events),
        )
        .await
        .expect("the channel stayed open after the target closed it")
        .unwrap();
        drop(ops_tx);
    }

    /// A channel aborted before its pump starts applies nothing, not even the
    /// operations queued first, however often it is tried.
    #[tokio::test]
    async fn an_abort_before_the_pump_starts_applies_nothing() {
        for _ in 0..200 {
            let (target, _reads_done) = stalled_target();
            let (ops_tx, mut ops_rx) = mpsc::unbounded_channel();
            ops_tx
                .send(ChannelOperation::RequestExec("rm".into()))
                .unwrap();
            ops_tx.send(ChannelOperation::Eof).unwrap();
            let abort = CancellationToken::new();
            abort.cancel();
            let events = std::future::ready(Ok(()));
            pump(&*target, &mut ops_rx, &abort, events).await.unwrap();
            assert!(
                target.written.lock().unwrap().is_empty(),
                "applied after the abort: {:?}",
                target.written.lock().unwrap()
            );
        }
    }

    /// Aborting ends the channel at once although a write to the target never
    /// completes and a close is queued behind it, and nothing is written.
    #[tokio::test]
    async fn aborting_ends_the_channel_while_input_waits_to_be_written() {
        let (target, _reads_done) = stalled_target();
        let (ops_tx, mut ops_rx) = mpsc::unbounded_channel();
        ops_tx.send(data(b"a")).unwrap();
        ops_tx.send(ChannelOperation::Close).unwrap();
        let abort = CancellationToken::new();
        tokio::spawn({
            let abort = abort.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                abort.cancel();
            }
        });

        let events = std::future::pending::<Result<(), SshClientError>>();
        tokio::time::timeout(TIMEOUT, pump(&*target, &mut ops_rx, &abort, events))
            .await
            .expect("an abort must end the channel despite the stalled write")
            .unwrap();
        assert!(target.written.lock().unwrap().is_empty());
    }

    /// Target output of `len` bytes, each a function of its offset.
    fn target_output(len: usize, seed: u8) -> Bytes {
        Bytes::from((0..len).map(|i| (i % 251) as u8 ^ seed).collect::<Vec<_>>())
    }

    /// A message as large as russh 0.67 joins (2 MiB) and a little more is
    /// cut into pieces of at most 32 KiB, in order, that share its buffer.
    #[test]
    fn large_output_is_split_into_pieces_that_share_its_buffer() {
        let len = 2 * 1024 * 1024 + 5;
        let data = target_output(len, 0);
        let pieces: Vec<Bytes> = output_pieces(data.clone()).collect();

        assert_eq!(pieces.len(), len.div_ceil(TARGET_OUTPUT_PIECE));
        assert!(pieces.iter().all(|p| p.len() <= TARGET_OUTPUT_PIECE));
        assert_eq!(pieces.last().map(Bytes::len), Some(5));
        assert_eq!(pieces.concat(), data.to_vec());
        let mut offset = 0;
        for piece in &pieces {
            assert_eq!(piece.as_ptr(), data.as_ptr().wrapping_add(offset));
            offset += piece.len();
        }

        let small = Bytes::from_static(b"prompt$ ");
        assert_eq!(
            output_pieces(small.clone()).collect::<Vec<_>>(),
            vec![small]
        );
        assert_eq!(output_pieces(Bytes::new()).count(), 0);
    }

    fn event_data(event: &RCEvent) -> &Bytes {
        match event {
            RCEvent::Output(_, data) | RCEvent::ExtendedData { data, .. } => data,
            other => panic!("unexpected event {other:?}"),
        }
    }

    /// A fast target and a slow client: the target sends 96 MiB in 2 MiB
    /// messages and the client reads only once the queue toward it is full.
    /// The full queue holds at most its capacity times 32 KiB (32 MiB), not
    /// its capacity times 2 MiB (2 GiB), and everything arrives in order.
    #[tokio::test]
    async fn fast_target_and_slow_client_hold_at_most_a_queue_of_pieces() {
        const MESSAGES: usize = 48;
        const MESSAGE: usize = 2 * 1024 * 1024;
        let bound = super::super::EVENT_QUEUE_CAPACITY * TARGET_OUTPUT_PIECE;
        assert_eq!(bound, 32 * 1024 * 1024);

        let channel = uuid::Uuid::new_v4();
        let (events_tx, mut events_rx) = mpsc::channel(super::super::EVENT_QUEUE_CAPACITY);
        let probe = events_tx.clone();
        let target = tokio::spawn(async move {
            for index in 0..MESSAGES {
                let data = target_output(MESSAGE, index as u8);
                let result = if index % 2 == 0 {
                    send_output(&events_tx, data, |piece| RCEvent::Output(channel, piece)).await
                } else {
                    send_output(&events_tx, data, |piece| RCEvent::ExtendedData {
                        channel,
                        data: piece,
                        ext: 1,
                    })
                    .await
                };
                result.unwrap();
            }
        });

        let mut most_held = 0;
        let mut received = Vec::with_capacity(MESSAGES * MESSAGE);
        loop {
            // The single-threaded runtime runs the target only while the
            // client waits here, so the queue is read only when full.
            while probe.capacity() > 0 && !target.is_finished() {
                tokio::task::yield_now().await;
            }
            let mut held = 0;
            let mut read = 0;
            while let Ok(event) = events_rx.try_recv() {
                let data = event_data(&event);
                assert!(data.len() <= TARGET_OUTPUT_PIECE);
                held += data.len();
                read += 1;
                received.extend_from_slice(data);
            }
            most_held = most_held.max(held);
            if read == 0 && target.is_finished() {
                break;
            }
        }
        target.await.unwrap();

        assert!(most_held <= bound, "{most_held} bytes held, over {bound}");
        assert_eq!(most_held, bound, "the queue never filled");
        let expected: Vec<u8> = (0..MESSAGES)
            .flat_map(|index| target_output(MESSAGE, index as u8).to_vec())
            .collect();
        assert!(
            received == expected,
            "the output arrived changed or out of order"
        );
    }
}
