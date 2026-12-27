//! Clipboard texts on their way through a desktop session.

use std::ops::Deref;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// A clipboard text. Its clones share it, and with it the room it was given, which is
/// given back when the last of them is dropped.
#[derive(Debug, Clone)]
pub struct DesktopText(Arc<HeldText>);

#[derive(Debug)]
struct HeldText {
    text: String,
    room: Option<OwnedSemaphorePermit>,
}

impl DesktopText {
    pub(super) fn hold(&mut self, room: OwnedSemaphorePermit) {
        if let Some(held) = Arc::get_mut(&mut self.0) {
            held.room = Some(room);
        } else {
            self.0 = Arc::new(HeldText {
                text: self.0.text.clone(),
                room: Some(room),
            });
        }
    }
}

impl From<String> for DesktopText {
    fn from(text: String) -> Self {
        Self(Arc::new(HeldText { text, room: None }))
    }
}

impl Deref for DesktopText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0.text
    }
}

impl AsRef<[u8]> for DesktopText {
    fn as_ref(&self) -> &[u8] {
        self.0.text.as_bytes()
    }
}

/// How many bytes of clipboard texts from one viewer may be on their way to the target.
const CLIPBOARD_ROOM_BYTES: u32 = 32 * 1024 * 1024;

/// Room for the clipboard texts a viewer sends.
#[derive(Debug, Clone)]
pub struct ClipboardRoom(Arc<Semaphore>);

impl Default for ClipboardRoom {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(CLIPBOARD_ROOM_BYTES as usize)))
    }
}

impl ClipboardRoom {
    /// Gives `text` its room. `false` when too much waits for the target already: the
    /// text must then be dropped.
    #[must_use]
    pub fn hold(&self, text: &mut DesktopText) -> bool {
        let bytes = u32::try_from(text.len())
            .unwrap_or(u32::MAX)
            .min(CLIPBOARD_ROOM_BYTES);
        let Ok(room) = self.0.clone().try_acquire_many_owned(bytes) else {
            return false;
        };
        text.hold(room);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(len: usize) -> DesktopText {
        "a".repeat(len).into()
    }

    #[test]
    fn a_viewers_texts_are_limited_until_they_are_freed() {
        const HALF: usize = CLIPBOARD_ROOM_BYTES as usize / 2;
        let room = ClipboardRoom::default();
        let (mut first, mut second) = (text(HALF), text(HALF));
        assert!(room.hold(&mut first));
        assert!(room.hold(&mut second));
        assert!(!room.hold(&mut text(1)));

        let clone = first.clone();
        drop(first);
        assert!(!room.hold(&mut text(1)));
        drop(clone);
        assert!(room.hold(&mut text(1)));
    }

    #[test]
    fn a_text_larger_than_the_room_passes_alone() {
        let room = ClipboardRoom::default();
        let mut large = text(2 * CLIPBOARD_ROOM_BYTES as usize);
        assert!(room.hold(&mut large));
        assert!(!room.hold(&mut text(1)));
    }
}
