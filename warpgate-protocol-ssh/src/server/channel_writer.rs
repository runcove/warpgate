use std::sync::Arc;

use anyhow::{Result, anyhow};
use bytes::Bytes;
use russh::ChannelId;
use russh::server::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

/// How many of the target's events (output, its end, exit statuses, closes) may
/// be outstanding towards the client at once.
///
/// A slot must be claimed by the session event loop *before* it takes a
/// target-side event off its queue, never by parking inside the write. The
/// loop is what completes the russh handler callbacks, and the russh reader —
/// blocked for as long as a callback is outstanding — is the only thing that
/// can process the client's `CHANNEL_WINDOW_ADJUST`. A loop parked on a write
/// that only the client's window can release deadlocks the session (#2494).
pub const OUTBOUND_DATA_SLOTS: usize = 64;

#[derive(Debug)]
enum ChannelWriteOperation {
    /// Target output keeps its place in its channel's window until russh has
    /// sent it, so the bytes are passed on as they are, never copied.
    Data(Handle, ChannelId, Bytes),
    ExtendedData(Handle, ChannelId, u32, Bytes),
    Eof(Handle, ChannelId),
    Close(Handle, ChannelId),
    ExitStatus(Handle, ChannelId, u32),
    ExitSignal(Handle, ChannelId, russh::Sig, bool, String, String),
    Flush(oneshot::Sender<()>),
}

/// The permit rides along so it is released once the write has actually reached
/// russh, not when it was queued.
type Queued = (ChannelWriteOperation, Option<OwnedSemaphorePermit>);

/// Sequences everything the session sends to the client through one queue, so
/// per-channel ordering (data before EOF before close) holds without callers
/// flushing by hand, and runs the writes in the background so a stalled client
/// window never parks the session event loop.
///
/// The queue is unbounded because enqueueing must not block; what bounds it is
/// [`OUTBOUND_DATA_SLOTS`] on everything the target sends. The rest are one per
/// client request or per channel.
pub struct ChannelWriter {
    tx: mpsc::UnboundedSender<Queued>,
    data_slots: Arc<Semaphore>,
    /// How many chunks of data were queued for the client, for tests
    #[cfg(test)]
    data_queued: Arc<std::sync::atomic::AtomicUsize>,
}

impl ChannelWriter {
    pub fn new() -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<Queued>();
        tokio::spawn(async move {
            while let Some((operation, _slot)) = rx.recv().await {
                match operation {
                    ChannelWriteOperation::Data(handle, channel, data) => {
                        let _ = handle.data(channel, data).await;
                    }
                    ChannelWriteOperation::ExtendedData(handle, channel, ext, data) => {
                        let _ = handle.extended_data(channel, ext, data).await;
                    }
                    ChannelWriteOperation::Eof(handle, channel) => {
                        let _ = handle.eof(channel).await;
                    }
                    ChannelWriteOperation::Close(handle, channel) => {
                        let _ = handle.close(channel).await;
                    }
                    ChannelWriteOperation::ExitStatus(handle, channel, status) => {
                        let _ = handle.exit_status_request(channel, status).await;
                    }
                    ChannelWriteOperation::ExitSignal(
                        handle,
                        channel,
                        signal,
                        core_dumped,
                        message,
                        lang_tag,
                    ) => {
                        let _ = handle
                            .exit_signal_request(channel, signal, core_dumped, message, lang_tag)
                            .await;
                    }
                    ChannelWriteOperation::Flush(reply) => {
                        let _ = reply.send(());
                    }
                }
            }
        });
        Self {
            tx,
            data_slots: Arc::new(Semaphore::new(OUTBOUND_DATA_SLOTS)),
            #[cfg(test)]
            data_queued: Arc::default(),
        }
    }

    #[cfg(test)]
    pub fn data_queued(&self) -> usize {
        self.data_queued.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The outbound data budget, to be claimed before accepting target-side
    /// work. See [`OUTBOUND_DATA_SLOTS`].
    pub fn data_slots(&self) -> Arc<Semaphore> {
        self.data_slots.clone()
    }

    fn enqueue(
        &self,
        operation: ChannelWriteOperation,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        #[cfg(test)]
        if matches!(
            operation,
            ChannelWriteOperation::Data(..) | ChannelWriteOperation::ExtendedData(..)
        ) {
            self.data_queued
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.tx
            .send((operation, slot))
            .map_err(|_| anyhow!("ChannelWriter task has stopped"))
    }

    /// `slot` is the budget claimed for the target's event, here and below.
    /// Warpgate's own output
    /// (service messages, the target menu) passes `None`: it is emitted per
    /// user interaction, not per target byte, so it needs no budget and must
    /// never wait for one.
    pub fn write<D: Into<Bytes>>(
        &self,
        handle: Handle,
        channel: ChannelId,
        data: D,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        self.enqueue(
            ChannelWriteOperation::Data(handle, channel, data.into()),
            slot,
        )
    }

    pub fn write_extended<D: Into<Bytes>>(
        &self,
        handle: Handle,
        channel: ChannelId,
        ext: u32,
        data: D,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        self.enqueue(
            ChannelWriteOperation::ExtendedData(handle, channel, ext, data.into()),
            slot,
        )
    }

    pub fn eof(
        &self,
        handle: Handle,
        channel: ChannelId,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        self.enqueue(ChannelWriteOperation::Eof(handle, channel), slot)
    }

    pub fn close(
        &self,
        handle: Handle,
        channel: ChannelId,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        self.enqueue(ChannelWriteOperation::Close(handle, channel), slot)
    }

    pub fn exit_status(
        &self,
        handle: Handle,
        channel: ChannelId,
        status: u32,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        self.enqueue(
            ChannelWriteOperation::ExitStatus(handle, channel, status),
            slot,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn exit_signal(
        &self,
        handle: Handle,
        channel: ChannelId,
        signal: russh::Sig,
        core_dumped: bool,
        message: String,
        lang_tag: String,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        self.enqueue(
            ChannelWriteOperation::ExitSignal(
                handle,
                channel,
                signal,
                core_dumped,
                message,
                lang_tag,
            ),
            slot,
        )
    }

    /// Returns once all previously queued operations have completed. Only safe
    /// off the event loop, or under a timeout: a stalled client window holds
    /// the queue up indefinitely.
    pub async fn flush(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.enqueue(ChannelWriteOperation::Flush(tx), None)?;
        rx.await
            .map_err(|_| anyhow!("ChannelWriter flush failed"))?;
        Ok(())
    }
}
