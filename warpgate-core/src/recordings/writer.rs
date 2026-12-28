use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use sea_orm::{ActiveModelTrait, DatabaseConnection, DbErr, EntityTrait};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::error;
use uuid::Uuid;
use warpgate_common::try_block;
use warpgate_db_entities::Recording;

use super::storage::RecordingSink;
use super::{Error, FailureReporter, LiveMap, Result};

/// Capacity of both the disk-write queue and the live broadcast ring. They must
/// stay equal: the live-stream lag heal relies on any item dropped from the
/// broadcast ring already having left the disk queue (so it is on disk, or at
/// most one item is mid-write). That holds only because a producer blocks on the
/// full disk queue before it can broadcast, so the ring cannot outrun the queue
/// by more than its own capacity. Raising the ring above the queue breaks it. The
/// same goes for [`RECORDING_QUEUE_BYTES`], which limits both by bytes.
const RECORDING_QUEUE_CAPACITY: usize = 1024;

/// How many bytes may wait for the disk in one file's queue, and how many are kept
/// for its live viewers. The snapshot of a
/// largest screen has just room in it, or some 380 pieces of output of the
/// largest size.
const RECORDING_QUEUE_BYTES: u32 = 16 * 1024 * 1024;

/// One item of a recording's primary data stream, broadcast to live viewers.
/// `offset` is the total bytes written through this item (its end position in
/// `data.ndjson`), so a viewer that loaded a snapshot covering the first `N`
/// bytes keeps only chunks with `offset > N` — splicing the live tail onto the
/// snapshot with neither a gap nor a duplicate. Both players use this: the
/// snapshot boundary is the `Content-Length` of the raw file they fetched.
#[derive(Clone, Debug)]
pub struct LiveChunk {
    pub offset: u64,
    pub data: Bytes,
}

/// What an item takes of [`RECORDING_QUEUE_BYTES`]: one larger than all of it takes
/// all.
fn queue_room(data: &Bytes) -> u32 {
    u32::try_from(data.len())
        .unwrap_or(u32::MAX)
        .min(RECORDING_QUEUE_BYTES)
}

/// The latest items of a recording, for its live viewers.
#[derive(Default)]
struct LiveTail {
    chunks: VecDeque<LiveChunk>,
    /// What `chunks` take, by [`queue_room`].
    bytes: u32,
}

impl LiveTail {
    fn push(&mut self, chunk: LiveChunk) {
        self.bytes += queue_room(&chunk.data);
        self.chunks.push_back(chunk);
        while self.bytes > RECORDING_QUEUE_BYTES || self.chunks.len() > RECORDING_QUEUE_CAPACITY {
            let Some(oldest) = self.chunks.pop_front() else {
                break;
            };
            self.bytes -= queue_room(&oldest.data);
        }
    }

    fn get(&self, offset: u64) -> Option<LiveChunk> {
        let index = self
            .chunks
            .binary_search_by_key(&offset, |chunk| chunk.offset);
        self.chunks.get(index.ok()?).cloned()
    }
}

/// Broadcasts a recording to its live viewers. The ring carries only the offsets of
/// the items: it would keep an item until every viewer has read it, whatever its size.
#[derive(Clone)]
pub(super) struct LiveSender {
    ring: broadcast::Sender<u64>,
    tail: Arc<std::sync::Mutex<LiveTail>>,
}

impl LiveSender {
    fn new() -> Self {
        Self {
            ring: broadcast::channel(RECORDING_QUEUE_CAPACITY).0,
            tail: Arc::default(),
        }
    }

    fn send(&self, chunk: LiveChunk) {
        let mut tail = self.tail.lock().unwrap_or_else(PoisonError::into_inner);
        if self.ring.receiver_count() == 0 {
            *tail = LiveTail::default();
            return;
        }
        let offset = chunk.offset;
        tail.push(chunk);
        let _ = self.ring.send(offset);
    }

    pub(super) fn subscribe(&self) -> LiveReceiver {
        // Not while an item is sent, which would then be missing from the tail.
        let _tail = self.tail.lock().unwrap_or_else(PoisonError::into_inner);
        LiveReceiver {
            ring: self.ring.subscribe(),
            tail: self.tail.clone(),
        }
    }
}

/// A live viewer's end of a recording. It keeps the tail, so what was sent before the
/// recording ended can still be read.
pub struct LiveReceiver {
    ring: broadcast::Receiver<u64>,
    tail: Arc<std::sync::Mutex<LiveTail>>,
}

impl LiveReceiver {
    /// The next item, or `Lagged` when it is no longer kept, by number or by bytes.
    pub async fn recv(&mut self) -> std::result::Result<LiveChunk, RecvError> {
        let offset = self.ring.recv().await?;
        let tail = self.tail.lock().unwrap_or_else(PoisonError::into_inner);
        tail.get(offset).ok_or(RecvError::Lagged(1))
    }
}

/// What a writer's queue carries to its task.
enum Queued {
    /// With its part of the queue's bytes, given back once it is written or
    /// dropped.
    Data(Bytes, OwnedSemaphorePermit),
    /// Answered once everything queued before it is written and flushed; dropped
    /// unanswered when the recording has failed.
    Flush(oneshot::Sender<()>),
}

/// The sending end of a writer's queue, which is full by items or by bytes.
#[derive(Clone)]
struct Queue {
    sender: mpsc::Sender<Queued>,
    /// What is left of [`RECORDING_QUEUE_BYTES`].
    room: Arc<Semaphore>,
}

impl Queue {
    fn new() -> (Self, mpsc::Receiver<Queued>) {
        let (sender, receiver) = mpsc::channel(RECORDING_QUEUE_CAPACITY);
        let room = Arc::new(Semaphore::new(RECORDING_QUEUE_BYTES as usize));
        (Self { sender, room }, receiver)
    }

    /// Waits while the queue is full. An item larger than all of it waits until it
    /// is the only one.
    async fn push(&self, data: Bytes) -> Result<()> {
        let room = self
            .room
            .clone()
            .acquire_many_owned(queue_room(&data))
            .await;
        let room = room.map_err(|_| Error::Closed)?;
        self.send(Queued::Data(data, room)).await
    }

    async fn send(&self, item: Queued) -> Result<()> {
        self.sender.send(item).await.map_err(|_| Error::Closed)
    }
}

#[derive(Clone)]
pub struct RawRecordingWriter {
    queue: Queue,
    live_sender: LiveSender,
    /// Running byte offset to hand out. Live viewers rely on this matching the
    /// on-disk byte order, which holds because every write to a recording is
    /// serialized by `NDJsonRecordingWriter`'s `write_order` lock: that writer is not
    /// `Clone`, so tasks share the one instance (through an `Arc`) and its single
    /// lock, and the counter can't diverge from disk order.
    offset: Arc<AtomicU64>,
    drop_signal: mpsc::Sender<()>,
    /// Shared by every writer of this recording.
    reporter: Arc<FailureReporter>,
}

impl RawRecordingWriter {
    pub(super) async fn new(
        mut sink: RecordingSink,
        live: Option<LiveMap>,
        shutdown: WriterShutdown,
        ticket: WriterTicket,
        reporter: Arc<FailureReporter>,
    ) -> Result<Self> {
        let recording_id = ticket.recording_id();
        let (queue, mut receiver) = Queue::new();
        let (drop_signal, mut drop_receiver) = mpsc::channel(1);
        let WriterShutdown { token, tracker } = shutdown;

        // Register in the live-subscription map only when this file is the live stream
        // (see `RecordingWriterOpener::open`). Sidecars pass `None` so they don't clobber
        // the data writer's entry, which shares the same recording id.
        let live_sender = LiveSender::new();
        if let Some(live) = live {
            {
                let mut live = live.lock().await;
                live.insert(recording_id, live_sender.clone());
            }
            tokio::spawn({
                let id = recording_id;
                async move {
                    let _ = drop_receiver.recv().await;
                    let mut live = live.lock().await;
                    live.remove(&id);
                }
            });
        }

        let task_reporter = reporter.clone();
        tracker.spawn(async move {
            let mut written = true;
            try_block!(async {
                let mut last_flush = Instant::now();
                loop {
                    if last_flush.elapsed() > Duration::from_secs(5) {
                        last_flush = Instant::now();
                        sink.flush().await?;
                    }
                    tokio::select! {
                        item = receiver.recv() => match item {
                            Some(item) => {
                                if write_queued(&mut sink, item, &task_reporter).await? {
                                    last_flush = Instant::now();
                                }
                            }
                            None => break,
                        },
                        () = token.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_millis(5000)) => ()
                    }
                }

                // Closed first when the writer was shut down: a later write then
                // fails instead of being accepted and lost. What was accepted is
                // still written, also from a sender that has its place in the
                // queue but has not filled it yet, which only `recv` waits for.
                receiver.close();
                while let Some(item) = receiver.recv().await {
                    write_queued(&mut sink, item, &task_reporter).await?;
                }
                Ok::<(), anyhow::Error>(())
            } catch (error: anyhow::Error) {
                written = false;
                // Reported before the queue closes, so the line carries the real
                // cause rather than a writer's later "Writer is closed". Reported
                // even during shutdown: the drain's writes are real ones.
                task_reporter.sink_failed(&format_args!("{error:#}"));
                // Every later write then fails at once instead of filling the
                // queue and blocking its session while the sink finalizes, and a
                // waiting flush is answered (as failed) now, also one whose sender
                // has its place in the queue but has not filled it yet.
                receiver.close();
                while receiver.recv().await.is_some() {}
            });

            // Crashed writer leaves the recording scratch as-is
            try_block!(async {
                let scratch = sink.finalize().await?;
                if written {
                    ticket.finished(scratch).await?;
                }
                Ok::<(), Error>(())
            } catch (error: Error) {
                error!(%error, "Failed to finalize recording");
                task_reporter.sink_failed(&error);
            });
        });

        Ok(Self {
            queue,
            live_sender,
            offset: Arc::new(AtomicU64::new(0)),
            drop_signal,
            reporter,
        })
    }

    /// Reports this recording's failure (`cause`, typically the error a write
    /// returned) with the [`super::log_text::SESSION_RECORDING_FAILED`] line, unless
    /// it was already reported. Returns whether the session must now be closed.
    pub fn write_failed(&self, cause: &dyn std::fmt::Display) -> bool {
        self.reporter.write_failed(cause)
    }

    pub async fn write(&self, data: &[u8]) -> Result<()> {
        let data = Bytes::from(data.to_vec());
        self.queue.push(data.clone()).await?;
        // Tag with the end byte offset (bytes written through this item) after it
        // is durably queued, so a live viewer's offset matches the on-disk order.
        let offset = self.offset.fetch_add(data.len() as u64, Ordering::SeqCst) + data.len() as u64;
        self.live_sender.send(LiveChunk { offset, data });
        Ok(())
    }
}

impl RawRecordingWriter {
    /// Waits until everything written so far has reached the sink and been
    /// flushed. [`Error::Closed`] when the recording has failed (its real cause is
    /// already reported) or is closing.
    pub async fn flush(&self) -> Result<()> {
        let (ack, acked) = oneshot::channel();
        self.queue.send(Queued::Flush(ack)).await?;
        acked.await.map_err(|_| Error::Closed)
    }
}

/// Writes one queued item. `true` when it was a flush.
///
/// A failed S3 push is a failed recording, reported at once. When unrecorded
/// sessions are refused it ends the writer like any other failure (its session then
/// closes at its next write); otherwise the local scratch goes on being written,
/// and is kept, since the upload cannot be completed.
async fn write_queued(
    sink: &mut RecordingSink,
    item: Queued,
    reporter: &FailureReporter,
) -> Result<bool> {
    match item {
        Queued::Data(bytes, _room) => {
            match sink.write_all(&bytes).await {
                Err(error @ Error::RemotePush(_)) if !reporter.required() => {
                    reporter.sink_failed(&error);
                }
                result => result?,
            }
            Ok(false)
        }
        Queued::Flush(ack) => {
            // Reported before `ack` drops: the waiting session then sees the
            // writer closed, and its own report must not be the first.
            if let Err(error) = sink.flush().await {
                reporter.sink_failed(&error);
                return Err(error);
            }
            let _ = ack.send(());
            Ok(true)
        }
    }
}

impl Drop for RawRecordingWriter {
    fn drop(&mut self) {
        let signal = std::mem::replace(&mut self.drop_signal, mpsc::channel(1).0);
        tokio::spawn(async move { signal.send(()).await });
    }
}

pub struct NDJsonRecordingWriter {
    pub(crate) inner: RawRecordingWriter,
    write_order: Mutex<()>,
}

impl NDJsonRecordingWriter {
    pub(crate) fn new(inner: RawRecordingWriter) -> Self {
        Self {
            inner,
            write_order: Mutex::new(()),
        }
    }

    /// As [`RawRecordingWriter::write_failed`].
    pub fn write_failed(&self, cause: &dyn std::fmt::Display) -> bool {
        self.inner.write_failed(cause)
    }

    /// As [`RawRecordingWriter::flush`].
    pub async fn flush(&self) -> Result<()> {
        self.inner.flush().await
    }

    /// Writes an empty line, which NDJSON readers skip: a recording's first write
    /// when it must show at once that its file accepts writes.
    pub async fn write_empty_line(&self) -> Result<()> {
        let _order = self.write_order.lock().await;
        self.inner.write(b"\n").await
    }

    pub async fn write_json_line<I: Serialize>(&self, value: I) -> Result<usize> {
        // A fresh buffer per line: one kept across lines would stay as large
        // as the largest line for as long as the writer lives
        let mut line = serde_json::to_vec(&value).map_err(Error::Serialization)?;
        line.push(b'\n');
        let _order = self.write_order.lock().await;
        self.inner.write(&line).await?;
        Ok(line.len())
    }
}

mod completion {
    use super::*;

    pub struct WriterShutdown {
        pub token: CancellationToken,
        pub tracker: TaskTracker,
    }

    /// One completion struct shared by multiple writers (index, data) of one recording
    /// Writers get completion tickets via register_writer and the last ticket to close finalizes the DB entry
    pub struct RecordingCompletion {
        db: DatabaseConnection,
        recording_id: Uuid,
        state: Mutex<CompletionState>,
    }

    #[derive(Default)]
    struct CompletionState {
        open_writers: usize,
        /// Scratch files of the finished writers to be removed on completion
        scratch_paths: Vec<PathBuf>,
    }

    impl RecordingCompletion {
        pub fn new(db: DatabaseConnection, recording_id: Uuid) -> Arc<Self> {
            Arc::new(Self {
                db,
                recording_id,
                state: Mutex::default(),
            })
        }

        pub async fn register_writer(self: &Arc<Self>) -> WriterTicket {
            self.state.lock().await.open_writers += 1;
            WriterTicket {
                completion: self.clone(),
            }
        }
    }

    /// A ticket dropped without [`Self::finished`] keeps its recording from ever ending.
    #[must_use]
    pub struct WriterTicket {
        completion: Arc<RecordingCompletion>,
    }

    impl WriterTicket {
        pub fn recording_id(&self) -> Uuid {
            self.completion.recording_id
        }

        /// Hands over the writer's scratch path. The last ticket to finish marks the
        /// recording ended and only then removes every scratch, so a failure before
        /// that point leaves them all in place.
        pub async fn finished(self, scratch: Option<PathBuf>) -> Result<()> {
            use sea_orm::ActiveValue::Set;

            let completion = &self.completion;
            {
                let mut state = completion.state.lock().await;
                state.scratch_paths.extend(scratch);
                state.open_writers = state.open_writers.saturating_sub(1);
                if state.open_writers > 0 {
                    return Ok(());
                }
            }

            let recording = Recording::Entity::find_by_id(completion.recording_id)
                .one(&completion.db)
                .await?
                .ok_or_else(|| {
                    DbErr::RecordNotFound(format!("recording {}", completion.recording_id))
                })?;
            let mut model: Recording::ActiveModel = recording.into();
            model.ended = Set(Some(OffsetDateTime::now_utc()));
            model.update(&completion.db).await?;

            let scratch_paths = std::mem::take(&mut completion.state.lock().await.scratch_paths);
            for path in scratch_paths {
                if let Err(error) = tokio::fs::remove_file(&path).await {
                    error!(%error, ?path, "Failed to remove local recording scratch");
                }
            }
            Ok(())
        }
    }
}

pub use completion::{RecordingCompletion, WriterShutdown, WriterTicket};

#[cfg(test)]
mod tests {
    use futures::FutureExt;

    use super::*;

    const LIMIT: usize = RECORDING_QUEUE_BYTES as usize;

    fn item(len: usize) -> Bytes {
        Bytes::from(vec![0; len])
    }

    /// The queue takes no more than its bytes until an item is written: one that
    /// was only taken out of it still counts.
    #[tokio::test]
    async fn the_queue_is_limited_by_bytes() {
        let (queue, mut receiver) = Queue::new();
        for _ in 0..2 {
            queue.push(item(LIMIT / 2)).await.unwrap();
        }
        let mut next = Box::pin(queue.push(item(1)));
        assert!(next.as_mut().now_or_never().is_none());
        let written = receiver.recv().await;
        assert!(next.as_mut().now_or_never().is_none());
        drop(written);
        next.await.unwrap();
    }

    #[tokio::test]
    async fn an_item_larger_than_the_queue_gets_through_alone() {
        let (queue, mut receiver) = Queue::new();
        queue.push(item(1)).await.unwrap();
        let mut large = Box::pin(queue.push(item(2 * LIMIT)));
        assert!(large.as_mut().now_or_never().is_none());
        drop(receiver.recv().await);
        large.await.unwrap();
        let mut next = Box::pin(queue.push(item(1)));
        assert!(next.as_mut().now_or_never().is_none());
        assert!(matches!(
            receiver.recv().await,
            Some(Queued::Data(data, _)) if data.len() == 2 * LIMIT
        ));
        next.await.unwrap();
    }

    /// Who waits for room learns that the writer has failed.
    #[tokio::test]
    async fn a_closed_queue_keeps_no_one_waiting() {
        let (queue, receiver) = Queue::new();
        queue.push(item(LIMIT)).await.unwrap();
        let mut next = Box::pin(queue.push(item(1)));
        assert!(next.as_mut().now_or_never().is_none());
        drop(receiver);
        assert!(matches!(next.await, Err(Error::Closed)));
    }

    /// Who waits for a place in the queue learns at once that it has closed, and who
    /// waits for room as soon as the items before it are taken out.
    #[tokio::test]
    async fn a_queue_emptied_after_its_close_keeps_no_one_waiting() {
        let (queue, mut receiver) = Queue::new();
        queue.push(item(LIMIT - 1)).await.unwrap();
        while queue
            .sender
            .try_send(Queued::Flush(oneshot::channel().0))
            .is_ok()
        {}
        let mut for_place = Box::pin(queue.push(item(1)));
        assert!(for_place.as_mut().now_or_never().is_none());
        let mut for_room = Box::pin(queue.push(item(LIMIT)));
        assert!(for_room.as_mut().now_or_never().is_none());

        receiver.close();
        assert!(matches!(for_place.await, Err(Error::Closed)));
        assert!(for_room.as_mut().now_or_never().is_none());
        while receiver.recv().await.is_some() {}
        assert!(matches!(for_room.await, Err(Error::Closed)));
        assert_eq!(queue.room.available_permits(), LIMIT);
    }

    /// A sender takes its place in the queue and then fills it, and the queue can close
    /// in between. These tests hold such a place over the close.
    #[cfg(feature = "sqlite")]
    mod a_place_held_over_the_close {
        use super::super::super::RecordingFile;
        use super::super::super::tests::{Harness, TwoFiles, in_time, recorded};
        use super::*;

        async fn start(h: &Harness) -> TwoFiles {
            let recording = h.recordings.start(&h.session_id, ()).await;
            recording.unwrap().unwrap()
        }

        /// Gives a writer that does not wait for the held place the time to end.
        async fn let_the_writer_go_on() {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }

        /// A flush put there after the writer has failed is answered, as failed. The
        /// session waiting for it holds the writer, so nothing else would end its wait.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn a_flush_is_answered_when_the_writer_fails() {
            let h = Harness::new(None).await;
            let TwoFiles { data, index } = start(&h).await;
            let sender = &data.queue.sender;
            let place = sender.clone().reserve_owned().await.unwrap();
            assert!(super::super::super::test_support::fail_open_recording_files(&h.root) >= 2);
            data.write(b"1\n").await.unwrap();
            in_time(sender.closed()).await;
            let_the_writer_go_on().await;

            let (ack, acked) = oneshot::channel();
            place.send(Queued::Flush(ack));
            assert!(in_time(acked).await.is_err());
            assert_eq!(h.recordings.failed_recordings(), 1);
            drop(index);
            h.wait_for_writers(0).await;
        }

        /// An item put there after the shutdown has begun is written before the
        /// recording ends; a write that comes later is refused.
        #[tokio::test]
        async fn an_item_is_written_when_the_writer_is_shut_down() {
            let h = Harness::new(None).await;
            let recording = start(&h).await;
            let data = &recording.data;
            data.write(b"1\n").await.unwrap();
            let line = Bytes::from_static(b"2\n");
            let room = data.queue.room.clone();
            let room = room.acquire_many_owned(queue_room(&line)).await.unwrap();
            let sender = &data.queue.sender;
            let place = sender.clone().reserve_owned().await.unwrap();
            h.recordings.shutdown.cancel();
            in_time(sender.closed()).await;
            let_the_writer_go_on().await;

            let refused = in_time(data.write(b"3\n")).await;
            assert!(matches!(refused, Err(Error::Closed)));
            place.send(Queued::Data(line, room));
            h.wait_for_writers(0).await;
            assert_eq!(recorded(&h, RecordingFile::NDJsonData).await, [1, 2]);
            assert!(h.ended().await.is_some());
            assert_eq!(h.recordings.failed_recordings(), 0);
        }
    }

    fn send_live(live: &LiveSender, lengths: &[usize]) {
        let mut offset = 0;
        for len in lengths {
            offset += *len as u64;
            live.send(LiveChunk {
                offset,
                data: item(*len),
            });
        }
    }

    /// A viewer that falls behind by bytes is told so, as one that does by number,
    /// and goes on with what is kept.
    #[tokio::test]
    async fn a_lagging_viewer_holds_no_more_than_the_limit() {
        let live = LiveSender::new();
        let mut viewer = live.subscribe();
        send_live(&live, &[LIMIT / 2, LIMIT / 2, LIMIT / 2]);
        assert_eq!(live.tail.lock().unwrap().bytes, RECORDING_QUEUE_BYTES);

        assert!(matches!(viewer.recv().await, Err(RecvError::Lagged(_))));
        for end in [LIMIT, LIMIT / 2 * 3] {
            let chunk = viewer.recv().await.unwrap();
            assert_eq!(chunk.offset, end as u64);
            assert_eq!(chunk.data.len(), LIMIT / 2);
        }
    }

    /// An item larger than the limit is kept alone, and can be read after the
    /// recording has ended.
    #[tokio::test]
    async fn a_live_viewer_gets_an_item_larger_than_the_limit() {
        let live = LiveSender::new();
        let mut viewer = live.subscribe();
        send_live(&live, &[1, 2 * LIMIT]);
        drop(live);
        assert!(matches!(viewer.recv().await, Err(RecvError::Lagged(_))));
        assert_eq!(viewer.recv().await.unwrap().data.len(), 2 * LIMIT);
        assert!(matches!(viewer.recv().await, Err(RecvError::Closed)));
    }

    #[tokio::test]
    async fn nothing_is_kept_without_a_live_viewer() {
        let live = LiveSender::new();
        send_live(&live, &[1]);
        assert!(live.tail.lock().unwrap().chunks.is_empty());
        let viewer = live.subscribe();
        send_live(&live, &[1]);
        assert_eq!(live.tail.lock().unwrap().chunks.len(), 1);
        drop(viewer);
        send_live(&live, &[1]);
        assert!(live.tail.lock().unwrap().chunks.is_empty());
    }
}
