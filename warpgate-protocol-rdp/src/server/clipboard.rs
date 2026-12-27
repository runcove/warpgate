use std::sync::{Arc, Mutex, PoisonError};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend, CliprdrBackendFactory};
use ironrdp_server::{CliprdrServerFactory, ServerEvent, ServerEventSender};
use tokio::sync::mpsc::{Sender, UnboundedSender};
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

impl ClipboardSink for ViewerSink {
    fn request(&self, message: ClipboardMessage) {
        if let Some(server) = self
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = server.send(ServerEvent::Clipboard(message));
        }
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
