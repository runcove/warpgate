//! The queue from a desktop backend to its viewer, limited by the bytes of its images
//! and clipboard texts.

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc::error::SendError;
use tokio::sync::mpsc::{Receiver, Sender, channel};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{DesktopEvent, DesktopText};

/// How many events may wait in a backend's own queue, however small they are.
pub const DESKTOP_EVENT_CAPACITY: usize = 1024;

/// How many bytes of images and clipboard texts from its target one desktop connection
/// may hold, over all its queues.
/// Two images of the largest VNC desktop (3840x2160) have just room.
const DESKTOP_PAYLOAD_BYTES: u32 = 64 * 1024 * 1024;

/// An image with its part of the connection's room. It is the owner behind the
/// event's [`Bytes`], so the room is given back once the last clone or slice of the
/// image is dropped, whichever queue that is in.
struct HeldImage {
    data: Bytes,
    _room: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for HeldImage {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// The sending end of a backend's events. Room for an image or a text is taken once,
/// before the first queue, so the queues after it need no limit of their own and cannot wait
/// for each other. Whoever keeps one for longer than it is on its way to the
/// viewer must copy it.
#[derive(Clone)]
pub struct DesktopEventSender {
    sender: Sender<DesktopEvent>,
    /// What is left of [`DESKTOP_PAYLOAD_BYTES`].
    room: Arc<Semaphore>,
}

impl DesktopEventSender {
    pub fn channel(capacity: usize) -> (Self, Receiver<DesktopEvent>) {
        let (sender, receiver) = channel(capacity);
        let room = Arc::new(Semaphore::new(DESKTOP_PAYLOAD_BYTES as usize));
        (Self { sender, room }, receiver)
    }

    /// Waits while the connection holds too much. One larger than all the room
    /// waits until it is the only one.
    pub async fn send(&self, event: DesktopEvent) -> Result<(), SendError<()>> {
        self.send_pending(&mut Some(event)).await
    }

    /// Like [`Self::send`], but `pending` keeps its event if this is dropped while it
    /// waits.
    pub async fn send_pending(
        &self,
        pending: &mut Option<DesktopEvent>,
    ) -> Result<(), SendError<()>> {
        let bytes = pending.as_mut().and_then(payload).map_or(0, |payload| {
            u32::try_from(payload.len())
                .unwrap_or(u32::MAX)
                .min(DESKTOP_PAYLOAD_BYTES)
        });
        let room = if bytes == 0 {
            None
        } else {
            tokio::select! {
                room = self.room.clone().acquire_many_owned(bytes) => {
                    Some(room.map_err(|_| SendError(()))?)
                }
                () = self.sender.closed() => return Err(SendError(())),
            }
        };
        let slot = self.sender.reserve().await?;
        if let Some(mut event) = pending.take() {
            if let (Some(payload), Some(room)) = (payload(&mut event), room) {
                payload.hold(room);
            }
            slot.send(event);
        }
        Ok(())
    }
}

/// What takes room in an event.
enum Payload<'a> {
    Image(&'a mut Bytes),
    Text(&'a mut DesktopText),
}

impl Payload<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Image(data) => data.len(),
            Self::Text(text) => text.len(),
        }
    }

    fn hold(self, room: OwnedSemaphorePermit) {
        match self {
            Self::Image(data) => {
                *data = Bytes::from_owner(HeldImage {
                    data: std::mem::take(data),
                    _room: room,
                });
            }
            Self::Text(text) => text.hold(room),
        }
    }
}

/// Without a wildcard, so that a new kind of event has to say whether it takes room.
const fn payload(event: &mut DesktopEvent) -> Option<Payload<'_>> {
    match event {
        DesktopEvent::RawImage { data, .. }
        | DesktopEvent::JpegImage { data, .. }
        | DesktopEvent::PngImage { data, .. }
        | DesktopEvent::Cursor { data, .. } => Some(Payload::Image(data)),
        DesktopEvent::Clipboard(text) => Some(Payload::Text(text)),
        DesktopEvent::State(_)
        | DesktopEvent::Resize { .. }
        | DesktopEvent::CopyRect { .. }
        | DesktopEvent::CursorDefault
        | DesktopEvent::CursorHidden
        | DesktopEvent::Bell
        | DesktopEvent::Error(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use futures::FutureExt;

    use super::*;
    use crate::DesktopRect;

    const LIMIT: usize = DESKTOP_PAYLOAD_BYTES as usize;

    fn image(len: usize) -> DesktopEvent {
        DesktopEvent::RawImage {
            rect: DesktopRect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
            data: Bytes::from(vec![0; len]),
        }
    }

    /// A viewer that takes the images but does not finish with them gets no more than
    /// the limit, and the event that waits is not lost.
    #[tokio::test]
    async fn images_are_limited_until_they_are_freed() {
        const IMAGE: usize = LIMIT / 4;
        let (events, mut receiver) = DesktopEventSender::channel(DESKTOP_EVENT_CAPACITY);
        let mut held = Vec::new();
        let mut pending = Some(image(IMAGE));
        while let Some(sent) = events.send_pending(&mut pending).now_or_never() {
            sent.unwrap();
            held.extend(receiver.recv().await);
            pending = Some(image(IMAGE));
        }
        assert_eq!(held.len(), 4);
        assert!(pending.is_some());

        // A clone in another queue still counts.
        let clone = held.first().cloned();
        held.clear();
        for _ in 0..3 {
            events.send(image(IMAGE)).now_or_never().unwrap().unwrap();
        }
        assert!(events.send_pending(&mut pending).now_or_never().is_none());
        drop(clone);
        events
            .send_pending(&mut pending)
            .now_or_never()
            .unwrap()
            .unwrap();
        assert!(pending.is_none());
    }

    #[tokio::test]
    async fn an_image_larger_than_the_limit_gets_through_alone() {
        let (events, mut receiver) = DesktopEventSender::channel(DESKTOP_EVENT_CAPACITY);
        events.send(image(1)).await.unwrap();
        let mut large = Box::pin(events.send(image(2 * LIMIT)));
        assert!(large.as_mut().now_or_never().is_none());
        drop(receiver.recv().await);
        large.await.unwrap();

        let mut next = Box::pin(events.send(image(1)));
        assert!(next.as_mut().now_or_never().is_none());
        assert!(matches!(
            receiver.recv().await,
            Some(DesktopEvent::RawImage { data, .. }) if data.len() == 2 * LIMIT
        ));
        next.await.unwrap();
    }

    #[tokio::test]
    async fn a_flood_of_texts_waits_for_the_viewer() {
        const TEXT: usize = 1024 * 1024;
        let text = || Some(DesktopEvent::Clipboard("a".repeat(TEXT).into()));
        let (events, mut receiver) = DesktopEventSender::channel(DESKTOP_EVENT_CAPACITY);
        let mut pending = text();
        while let Some(sent) = events.send_pending(&mut pending).now_or_never() {
            sent.unwrap();
            pending = text();
        }
        assert_eq!(receiver.len(), LIMIT / TEXT);

        let held = receiver.recv().await;
        assert!(events.send_pending(&mut pending).now_or_never().is_none());
        drop(held);
        events.send_pending(&mut pending).await.unwrap();
    }

    /// The end of a session is reported even while its images take all the room.
    #[tokio::test]
    async fn other_events_need_no_room() {
        let (events, _receiver) = DesktopEventSender::channel(DESKTOP_EVENT_CAPACITY);
        events.send(image(LIMIT)).await.unwrap();
        events
            .send(DesktopEvent::Bell)
            .now_or_never()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_viewer_that_leaves_keeps_no_one_waiting() {
        let (events, mut receiver) = DesktopEventSender::channel(DESKTOP_EVENT_CAPACITY);
        events.send(image(LIMIT)).await.unwrap();
        let held = receiver.recv().await;
        let mut next = Box::pin(events.send(image(1)));
        assert!(next.as_mut().now_or_never().is_none());
        drop(receiver);
        assert!(next.await.is_err());
        drop(held);
    }
}
