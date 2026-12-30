use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend, CliprdrBackendFactory};
use ironrdp_cliprdr::pdu::OwnedFormatDataResponse;
use ironrdp_server::{CliprdrServerFactory, ServerEvent, ServerEventSender};
use tokio::sync::mpsc::{Sender, UnboundedSender};
use tokio::sync::oneshot;
use tracing::warn;
use warpgate_core::{ClipboardRoom, DesktopInput, DesktopText};

use super::protocol::Event;
use crate::clipboard::{Clipboard, ClipboardSink};

type ServerSender = Arc<Mutex<Option<UnboundedSender<ServerEvent>>>>;

#[derive(Clone, Debug)]
struct ViewerSink {
    server: ServerSender,
    to_warpgate: Sender<Event>,
    room: ClipboardRoom,
}

impl ViewerSink {
    fn send(&self, event: ServerEvent) {
        if let Some(server) = self
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = server.send(event);
        }
    }
}

impl ClipboardSink for ViewerSink {
    type Sent = Option<SocketAddr>;

    fn request(&self, message: ClipboardMessage) {
        self.send(ServerEvent::Clipboard(message));
    }

    /// The server handles its events in order and writes each one out before the next, so
    /// the answer to a question queued behind the data says that the data was written.
    fn send_data(&self, data: OwnedFormatDataResponse) -> oneshot::Receiver<Self::Sent> {
        let (sent_tx, sent) = oneshot::channel();
        self.request(ClipboardMessage::SendFormatData(data));
        self.send(ServerEvent::GetLocalAddr(sent_tx));
        sent
    }

    fn text_received(&self, text: String) {
        let mut text = DesktopText::from(text);
        if !self.room.hold(&mut text) {
            warn!("Dropping a clipboard text: the target has not taken the earlier ones");
            return;
        }
        let _ = self
            .to_warpgate
            .try_send(Event::Input(DesktopInput::Clipboard(text)));
    }
}

#[derive(Clone, Debug)]
pub(super) struct ViewerClipboard(Clipboard<ViewerSink>);

impl ViewerClipboard {
    pub(super) fn new(to_warpgate: Sender<Event>) -> Self {
        Self(Clipboard::new(ViewerSink {
            server: ServerSender::default(),
            to_warpgate,
            room: ClipboardRoom::default(),
        }))
    }

    pub(super) fn offer(&self, text: String) {
        self.0.offer(text);
    }
}

impl CliprdrBackendFactory for ViewerClipboard {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(self.0.backend())
    }
}

impl ServerEventSender for ViewerClipboard {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        *self
            .0
            .sink()
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sender);
    }
}

impl CliprdrServerFactory for ViewerClipboard {}

#[cfg(test)]
mod tests {
    use ironrdp_cliprdr::pdu::{ClipboardFormatId, FormatDataRequest};
    use tokio::sync::mpsc::{channel, unbounded_channel};

    use super::*;

    /// The question about the data is queued behind it, and the next copy waits for the
    /// answer.
    #[test]
    fn the_next_copy_waits_until_the_viewer_was_sent_the_last_one() {
        let (event_tx, _event_rx) = channel(1);
        let (server_tx, mut server_rx) = unbounded_channel();
        let mut clipboard = ViewerClipboard::new(event_tx);
        clipboard.set_sender(server_tx);
        let mut backend = clipboard.build_cliprdr_backend();
        clipboard.offer("text".to_owned());
        while server_rx.try_recv().is_ok() {}

        // Whether the answer was the text, and the question queued behind it.
        let mut ask = || {
            backend.on_format_data_request(FormatDataRequest {
                format: ClipboardFormatId::CF_UNICODETEXT,
            });
            let Ok(ServerEvent::Clipboard(ClipboardMessage::SendFormatData(data))) =
                server_rx.try_recv()
            else {
                panic!("expected format data");
            };
            let question = match server_rx.try_recv() {
                Ok(ServerEvent::GetLocalAddr(question)) => Some(question),
                Ok(other) => panic!("unexpected {other:?}"),
                Err(_) => None,
            };
            (!data.is_error(), question)
        };

        let (sent, question) = ask();
        assert!(sent);
        let question = question.expect("a question behind the data");
        assert!(!ask().0);
        question.send(None).unwrap();
        assert!(ask().0);
    }
}
