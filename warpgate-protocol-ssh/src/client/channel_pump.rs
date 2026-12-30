use std::collections::VecDeque;
use std::future::Future;
use std::ops::ControlFlow;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use russh::client::Msg;
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::sync::Notify;
use tokio::sync::mpsc::{Sender, UnboundedReceiver};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use uuid::Uuid;

use super::error::SshClientError;
use super::output_window::{Backlog, OutputWindow};
use crate::{ChannelOperation, RCEvent};

/// How long the target may take nothing of the input that waits for it once the
/// client has closed the channel. Then the input is given up.
const CLOSED_INPUT_STALL_LIMIT: Duration = Duration::from_secs(60);

/// The most input one message to the target carries, whatever the target takes.
pub(super) const INPUT_PART: usize = 32 * 1024;

/// What a message from the target is to a channel.
pub(super) enum FromTarget {
    /// Output: plain, or extended with its code.
    Output(Option<u32>, Bytes),
    /// Something else to pass on, behind the output before it.
    Event(RCEvent),
    /// Output that is not passed on, of this length.
    Skipped(usize),
    Nothing,
    /// The target closed the channel.
    End,
}

/// Passes on `opened`, then what the target sends, as `sort` has it, until the
/// target closes the channel. It never stops reading: while the queue towards
/// the client is full, what waits is held here, merged and counted, and not in
/// russh, whose queue takes more room for the same output and, once full, stops
/// the whole connection. The channel's window bounds the output, and
/// [`Backlog::push_event`] the rest.
pub(super) async fn forward_output(
    mut read_half: ChannelReadHalf,
    window: &OutputWindow,
    events_tx: &Sender<RCEvent>,
    channel_id: Uuid,
    opened: RCEvent,
    sort: impl Fn(ChannelMsg) -> FromTarget,
) -> Result<(), SshClientError> {
    let mut backlog = Backlog::default();
    backlog.push_event(opened);
    let mut ended = false;
    while !(ended && backlog.is_empty()) {
        tokio::select! {
            biased;
            place = events_tx.reserve(), if !backlog.is_empty() => {
                let place = place.map_err(|_| SshClientError::MpscError)?;
                if let Some(event) = backlog.pop(window, channel_id) {
                    place.send(event);
                }
            }
            message = read_half.wait(), if !ended => {
                match message.map_or(FromTarget::End, &sort) {
                    FromTarget::Output(ext, data) => backlog.push_output(window, ext, &data),
                    FromTarget::Event(event) => backlog.push_event(event),
                    FromTarget::Skipped(len) => window.skip(len),
                    FromTarget::Nothing => {}
                    FromTarget::End => ended = true,
                }
            }
        }
    }
    Ok(())
}

/// The target-bound half of a channel.
pub(super) trait TargetWriter: Send + Sync {
    /// Applies one operation. A write waits for the target's window, so this
    /// can take as long as the target takes to read; `taken` is notified each
    /// time the target takes a part of it. `Break` ends the channel.
    fn apply(
        &self,
        operation: ChannelOperation,
        taken: &Notify,
    ) -> impl Future<Output = Result<ControlFlow<()>, SshClientError>> + Send;
}

/// Writes `data` to the target as its window allows, a part of at most
/// [`INPUT_PART`] at a time, and notifies `taken` after each.
pub(super) async fn write_data(
    target: &ChannelWriteHalf<Msg>,
    ext: Option<u32>,
    mut data: Bytes,
    taken: &Notify,
) -> Result<(), russh::Error> {
    while !data.is_empty() {
        // Without a window this waits for one with a single byte, so that any
        // the target opens is seen.
        let writable = target.writable_packet_size().await.clamp(1, INPUT_PART);
        let part = data.split_to(writable.min(data.len()));
        match ext {
            None => target.data_bytes(part).await?,
            Some(ext) => target.extended_data_bytes(ext, part).await?,
        }
        taken.notify_one();
    }
    Ok(())
}

/// Returns once nothing was `taken` for [`CLOSED_INPUT_STALL_LIMIT`].
async fn stalled(taken: &Notify) {
    while timeout(CLOSED_INPUT_STALL_LIMIT, taken.notified())
        .await
        .is_ok()
    {}
}

const fn closes(operation: &ChannelOperation) -> bool {
    matches!(operation, ChannelOperation::Close | ChannelOperation::Abort)
}

/// Applies the client's operations to the target in the order they arrived,
/// until the channel is closed. The close waits for the input before it for as
/// long as the target goes on taking that, and is applied without it once the
/// target does not. Once the connection to the target is over the operations
/// are dropped, and only the client closing the channel still counts: what the
/// target sent before is still on its way to the client.
async fn forward_operations<W: TargetWriter>(
    writer: &W,
    ops_rx: &mut UnboundedReceiver<ChannelOperation>,
) -> Result<(), SshClientError> {
    // What arrived during a write, looked through for a close.
    let mut ahead = VecDeque::new();
    // The client has closed the channel, or is gone: nothing more arrives.
    let mut closing = false;
    let taken = Notify::new();
    loop {
        let next = match ahead.pop_front() {
            Some(operation) => Some(operation),
            None => ops_rx.recv().await,
        };
        let Some(operation) = next else {
            return Ok(());
        };
        let mut write = pin!(writer.apply(operation, &taken));
        let applied = loop {
            tokio::select! {
                biased;
                applied = &mut write => break applied,
                next = ops_rx.recv(), if !closing => {
                    closing = next.as_ref().is_none_or(closes);
                    ahead.extend(next);
                }
                () = stalled(&taken), if closing => {
                    warn!("The target takes no more input of a channel the client closed: the rest is dropped");
                    return Ok(());
                }
            }
        };
        match applied {
            Ok(ControlFlow::Continue(())) => {}
            Ok(ControlFlow::Break(())) => return Ok(()),
            Err(SshClientError::Russh(russh::Error::SendError)) => break,
            Err(error) => return Err(error),
        }
    }
    drop(ahead);
    while !closing {
        closing = ops_rx.recv().await.as_ref().is_none_or(closes);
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

    use tokio::sync::mpsc;
    use tokio::time::Instant;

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
            _: &Notify,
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

    /// A target that takes one byte of its input every so often, or none.
    struct SlowTarget {
        pause: Option<Duration>,
        written: Mutex<usize>,
    }

    impl TargetWriter for SlowTarget {
        async fn apply(
            &self,
            operation: ChannelOperation,
            taken: &Notify,
        ) -> Result<ControlFlow<()>, SshClientError> {
            let ChannelOperation::Data(data) = operation else {
                return Ok(ControlFlow::Break(()));
            };
            for _ in data {
                match self.pause {
                    Some(pause) => tokio::time::sleep(pause).await,
                    None => std::future::pending().await,
                }
                *self.written.lock().unwrap() += 1;
                taken.notify_one();
            }
            Ok(ControlFlow::Continue(()))
        }
    }

    /// Once the client has closed the channel, input the target takes nothing
    /// of is given up after the limit; until then, or while the target takes
    /// any of it, it waits for as long as it needs.
    #[tokio::test(start_paused = true)]
    async fn a_close_waits_only_for_input_that_moves() {
        const ALMOST: Duration = Duration::from_secs(59);
        for (pause, closed, written, took) in [
            (None, true, 0, Some(CLOSED_INPUT_STALL_LIMIT)),
            (Some(ALMOST), true, 6, Some(ALMOST * 6)),
            (Some(CLOSED_INPUT_STALL_LIMIT * 10), false, 0, None),
        ] {
            let target = SlowTarget {
                pause,
                written: Mutex::new(0),
            };
            let (ops_tx, mut ops_rx) = mpsc::unbounded_channel();
            ops_tx.send(data(b"abc")).unwrap();
            ops_tx.send(data(b"def")).unwrap();
            if closed {
                ops_tx.send(ChannelOperation::Close).unwrap();
            }
            let start = Instant::now();
            let abort = CancellationToken::new();
            let events = std::future::pending::<Result<(), SshClientError>>();
            let ended = tokio::time::timeout(
                CLOSED_INPUT_STALL_LIMIT * 9,
                pump(&target, &mut ops_rx, &abort, events),
            )
            .await;
            assert_eq!(
                ended.is_ok().then(|| start.elapsed().as_secs()),
                took.map(|t| t.as_secs())
            );
            assert_eq!(*target.written.lock().unwrap(), written);
        }
    }
}
