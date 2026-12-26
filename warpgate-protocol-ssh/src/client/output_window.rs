//! What a target's output holds on its way to the client: the other direction
//! of `server::russh_handler`'s input windows, and the same rule. A channel
//! starts with a small window, which is given back to the target once the
//! output has been sent on to the client, so a client that does not read
//! holds its target back instead of filling Warpgate's memory.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use russh::Sig;
use tracing::debug;
use uuid::Uuid;

use super::handler::MAX_SOCKET_PATH;
use crate::RCEvent;
use crate::connection_memory::ChannelPlace;
use crate::input_budget::Share;
use crate::server::{CHANNEL_WINDOW, INITIAL_WINDOW, QUEUED_MESSAGE_COST};

/// The most output one event towards the client carries.
const OUTPUT_PIECE: usize = 32 * 1024;

/// The room a piece grows by while output is added to it: the most it holds
/// unused.
const OUTPUT_PIECE_STEP: usize = 512;

/// Once this many pieces wait on one channel, output is added to the last
/// piece of the same stream even if one of the other stream came after it. So
/// output that keeps switching between the two costs about what its bytes do.
/// Each stream stays in order; SSH promises nothing about the order between
/// them.
const MAX_WAITING_PIECES: usize = 64;

/// The most events other than output that a channel ever passes on, and so that
/// wait on it: that it is open, one end of output, and one exit status or
/// signal. [`Backlog::push_event`] drops repeats.
const MAX_WAITING_EVENTS: usize = 3;

/// The longest signal name, message and language tag of an exit signal, in
/// bytes. The rest is cut off.
const MAX_SIGNAL_NAME: usize = 64;
const MAX_SIGNAL_MESSAGE: usize = 256;
const MAX_LANGUAGE_TAG: usize = 32;

/// The most text an event other than output or an open carries.
pub const MAX_EXIT_TEXT: usize = MAX_SIGNAL_NAME + MAX_SIGNAL_MESSAGE + MAX_LANGUAGE_TAG;

/// Extended data as SSH defines it: standard error.
const STDERR: u32 = 1;

/// What a channel's output can take whatever is free of the user's budget: its
/// first window, and its pieces, with their unused room. After
/// [`MAX_WAITING_PIECES`] only full ones are added, and one of either stream
/// before and after each event. Then the events, and the socket path a
/// forwarded connection's recording keeps twice.
///
/// russh's own queue of the channel is not in it: the channel's task empties it
/// at all times ([`super::channel_pump::forward_output`]), so it holds what
/// arrives until that task runs.
pub const CHANNEL_OUTPUT_COST: usize = INITIAL_WINDOW as usize
    + (INITIAL_WINDOW as usize / OUTPUT_PIECE + MAX_WAITING_PIECES + SPLIT_PIECES)
        * QUEUED_MESSAGE_COST
    + SPLIT_PIECES * OUTPUT_PIECE_STEP
    + MAX_WAITING_EVENTS * QUEUED_MESSAGE_COST
    + MAX_EXIT_TEXT
    + 2 * MAX_SOCKET_PATH;
const SPLIT_PIECES: usize = 2 * (MAX_WAITING_EVENTS + 1);

/// How a program at the target ended by a signal, with the texts, which the
/// target chooses, cut to what [`MAX_EXIT_TEXT`] counts.
pub fn exit_signal(
    channel: Uuid,
    signal_name: Sig,
    core_dumped: bool,
    error_message: &str,
    lang_tag: &str,
) -> RCEvent {
    let signal_name = match signal_name {
        Sig::Custom(name) => Sig::Custom(start_of(&name, MAX_SIGNAL_NAME)),
        known => known,
    };
    RCEvent::ExitSignal {
        channel,
        signal_name,
        core_dumped,
        error_message: start_of(error_message, MAX_SIGNAL_MESSAGE),
        lang_tag: start_of(lang_tag, MAX_LANGUAGE_TAG),
    }
}

/// As much of `text` as fits in `limit` bytes, copied: cutting it in place
/// would keep the room it had.
fn start_of(text: &str, limit: usize) -> String {
    text.get(..text.floor_char_boundary(limit))
        .unwrap_or_default()
        .to_owned()
}

/// Gives the target `amount` more window on the channel.
pub type WindowGrant = Box<dyn Fn(u32) + Send + Sync>;

struct State {
    /// Output passed on and not yet sent to the client.
    held: usize,
    /// Output sent to the client whose window the target has not got back yet.
    to_return: usize,
    /// The window beyond [`INITIAL_WINDOW`].
    share: Share,
    /// The channel is over: nothing is given back any more.
    closed: bool,
}

impl State {
    const fn window(&self) -> usize {
        INITIAL_WINDOW as usize + self.share.amount()
    }

    /// As `WindowState::taken` in the other direction: window is given back
    /// once half of it has collected, more or less of it than was used as the
    /// budget allows.
    fn sent(&mut self, len: usize) -> Option<u32> {
        if self.closed {
            return None;
        }
        self.to_return += len;
        let window = self.window();
        if self.to_return < window / 2 {
            return None;
        }
        let amount = std::mem::take(&mut self.to_return);
        let more = self
            .share
            .grow(window.min((CHANNEL_WINDOW as usize).saturating_sub(window)));
        let less = self.share.yield_back(amount);
        u32::try_from((amount + more).saturating_sub(less)).ok()
    }

    /// Once the channel is over only the output still held needs a share.
    fn trim_share(&mut self) {
        if self.closed {
            self.share
                .shrink_to(self.held.saturating_sub(INITIAL_WINDOW as usize));
        }
    }
}

struct Shared {
    state: Mutex<State>,
    grant: WindowGrant,
    place: ChannelPlace,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sent(&self, len: usize) {
        let amount = self.lock().sent(len);
        if let Some(amount) = amount {
            (self.grant)(amount);
        }
    }
}

/// One channel's output window. Dropped when the channel is over.
pub struct OutputWindow(Arc<Shared>);

impl OutputWindow {
    /// The channel's `place` is held until the last of its output is gone.
    pub fn new(place: ChannelPlace, grant: WindowGrant) -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                held: 0,
                to_return: 0,
                share: place.output_share(),
                closed: false,
            }),
            grant,
            place,
        }))
    }

    /// `data` to pass on: its window is given back once the last copy of it is
    /// dropped, which is after it was sent to the client.
    fn hold(&self, data: Vec<u8>) -> Bytes {
        self.0.lock().held += data.len();
        self.0.place.progress().hold(data.len());
        Bytes::from_owner(HeldOutput {
            data,
            window: self.0.clone(),
        })
    }

    /// Output that is not passed on.
    pub fn skip(&self, len: usize) {
        self.0.sent(len);
    }
}

impl Drop for OutputWindow {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.closed = true;
        state.trim_share();
    }
}

struct HeldOutput {
    data: Vec<u8>,
    window: Arc<Shared>,
}

impl AsRef<[u8]> for HeldOutput {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for HeldOutput {
    fn drop(&mut self) {
        let mut state = self.window.lock();
        state.held = state.held.saturating_sub(self.data.len());
        state.trim_share();
        drop(state);
        self.window.sent(self.data.len());
        self.window.place.progress().sent(self.data.len());
    }
}

enum Waiting {
    /// Plain output, or extended output with its code.
    Output(Option<u32>, Vec<u8>),
    Event(Box<RCEvent>),
}

/// What a target sent on one channel and the client's queue had no room for
/// yet. The channel's window bounds its bytes, and merging the rest.
#[derive(Default)]
pub struct Backlog {
    waiting: VecDeque<Waiting>,
    /// The target has ended its output.
    eof: bool,
    /// The target has said how its program ended.
    exited: bool,
}

impl Backlog {
    pub const fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Adds an event behind the output before it. Only the channel's first end
    /// of output, and its first exit status or signal, are passed on.
    pub fn push_event(&mut self, event: RCEvent) {
        let repeated = match &event {
            RCEvent::Eof(_) => std::mem::replace(&mut self.eof, true),
            RCEvent::ExitStatus(..) | RCEvent::ExitSignal { .. } => {
                std::mem::replace(&mut self.exited, true)
            }
            _ => false,
        };
        if repeated {
            debug!("Dropping an event the target has already sent");
            return;
        }
        self.waiting.push_back(Waiting::Event(Box::new(event)));
    }

    /// Adds output, copied: `data` is part of a larger buffer, which is not to
    /// be kept for it.
    pub fn push_output(&mut self, window: &OutputWindow, ext: Option<u32>, data: &[u8]) {
        let many = self.waiting.len() >= MAX_WAITING_PIECES;
        let mut rest = data;
        // The last piece of the same stream, no further back than an event.
        let last = self
            .waiting
            .iter_mut()
            .rev()
            .take(if many { usize::MAX } else { 1 })
            .map_while(|waiting| match waiting {
                Waiting::Output(ext, piece) => Some((*ext, piece)),
                Waiting::Event(_) => None,
            })
            .find(|(of, _)| *of == ext);
        if let Some((_, piece)) = last {
            let room = OUTPUT_PIECE.saturating_sub(piece.len());
            let (now, later) = data.split_at(room.min(data.len()));
            if piece.capacity() - piece.len() < now.len() {
                piece.reserve_exact(now.len().max(OUTPUT_PIECE_STEP).min(room));
            }
            piece.extend_from_slice(now);
            rest = later;
        } else if many && ext.is_some_and(|ext| ext != STDERR) {
            // One more stream each time would be one more piece each time.
            debug!(?ext, "Dropping output of an unknown kind");
            window.skip(data.len());
            return;
        }
        for piece in rest.chunks(OUTPUT_PIECE) {
            self.waiting.push_back(Waiting::Output(ext, piece.to_vec()));
        }
    }

    /// The next event towards the client.
    pub fn pop(&mut self, window: &OutputWindow, channel: Uuid) -> Option<RCEvent> {
        Some(match self.waiting.pop_front()? {
            Waiting::Event(event) => *event,
            Waiting::Output(ext, mut data) => {
                data.shrink_to_fit();
                let data = window.hold(data);
                match ext {
                    None => RCEvent::Output(channel, data),
                    Some(ext) => RCEvent::ExtendedData { channel, data, ext },
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::connection_memory::ConnectionMemory;

    fn window() -> (Arc<ConnectionMemory>, OutputWindow, Arc<AtomicUsize>) {
        let memory = Arc::new(ConnectionMemory::default());
        let granted = Arc::new(AtomicUsize::new(0));
        let grant = granted.clone();
        let window = OutputWindow::new(
            memory.output_place().unwrap(),
            Box::new(move |amount| {
                grant.fetch_add(amount as usize, Ordering::SeqCst);
            }),
        );
        (memory, window, granted)
    }

    fn output(event: RCEvent) -> (Option<u32>, Bytes) {
        match event {
            RCEvent::Output(_, data) => (None, data),
            RCEvent::ExtendedData { data, ext, .. } => (Some(ext), data),
            other => panic!("unexpected event {other:?}"),
        }
    }

    /// Window is given back only as output is dropped, grows up to the
    /// largest while there is room, and what it grew by comes back once the
    /// channel is over and the last of its output is gone.
    #[test]
    fn window_follows_the_output_sent() {
        let (memory, window, granted) = window();
        let first = INITIAL_WINDOW as usize;
        let held = window.hold(vec![0; first]);
        let copy = held.clone();
        drop(held);
        assert_eq!(granted.load(Ordering::SeqCst), 0, "a copy is still held");
        drop(copy);
        assert_eq!(granted.load(Ordering::SeqCst), 2 * first, "doubled");

        for _ in 0..200 {
            drop(window.hold(vec![0; 32 * 1024]));
        }
        assert_eq!(memory.outputs.used(), CHANNEL_WINDOW as usize - first);

        let last: Vec<_> = (0..4).map(|_| window.hold(vec![0; 32 * 1024])).collect();
        let before = granted.load(Ordering::SeqCst);
        drop(window);
        assert_eq!(memory.outputs.used(), first, "what is beyond the first");
        drop(last);
        assert_eq!(memory.outputs.used(), 0);
        assert_eq!(granted.load(Ordering::SeqCst), before, "nobody to give to");
    }

    /// Output that keeps switching between streams takes few pieces, each
    /// stream arrives in order, and events stay behind the output before them.
    #[test]
    fn small_and_switching_output_is_merged_in_order() {
        const ROUNDS: usize = 40_000;
        let (_memory, window, _) = window();
        let channel = Uuid::new_v4();
        let mut backlog = Backlog::default();
        for i in 0..ROUNDS {
            backlog.push_output(&window, None, &[(i % 251) as u8]);
            backlog.push_output(&window, Some(STDERR), &[(i % 241) as u8]);
        }
        // Streams SSH does not know cannot take a piece each.
        for ext in 2..1000 {
            backlog.push_output(&window, Some(ext), b"x");
        }
        backlog.push_event(RCEvent::Eof(channel));
        backlog.push_output(&window, None, b"after");
        assert!(backlog.waiting.len() <= MAX_WAITING_PIECES + 8);
        let unused: usize = backlog
            .waiting
            .iter()
            .map(|waiting| match waiting {
                Waiting::Output(_, data) => data.capacity() - data.len(),
                Waiting::Event(_) => 0,
            })
            .sum();
        assert!(unused <= 4 * OUTPUT_PIECE_STEP, "{unused} unused");

        let (mut plain, mut stderr) = (Vec::new(), Vec::new());
        while let Some(event) = backlog.pop(&window, channel) {
            if matches!(event, RCEvent::Eof(_)) {
                break;
            }
            let (ext, data) = output(event);
            assert!(data.len() <= OUTPUT_PIECE);
            if ext.is_none() {
                plain.extend_from_slice(&data);
            } else {
                stderr.extend_from_slice(&data);
            }
        }
        assert!(plain.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
        assert!(
            stderr
                .iter()
                .enumerate()
                .all(|(i, b)| *b == (i % 241) as u8)
        );
        assert_eq!((plain.len(), stderr.len()), (ROUNDS, ROUNDS));
        let (_, after) = output(backlog.pop(&window, channel).unwrap());
        assert_eq!(&after[..], b"after");
        assert!(backlog.pop(&window, channel).is_none());
    }

    /// However often the target repeats them, one end of output and one exit
    /// status or signal are passed on, in order, with short texts.
    #[test]
    fn events_are_passed_on_once() {
        let (_memory, window, _) = window();
        let channel = Uuid::new_v4();
        let mut backlog = Backlog::default();
        backlog.push_event(RCEvent::Opened(channel));
        let long = "\u{20ac}".repeat(100_000);
        for _ in 0..1000 {
            backlog.push_event(RCEvent::Eof(channel));
            let name = Sig::Custom(long.clone());
            backlog.push_event(exit_signal(channel, name, false, &long, &long));
            backlog.push_event(RCEvent::ExitStatus(channel, 1));
        }
        assert_eq!(backlog.waiting.len(), MAX_WAITING_EVENTS);
        let mut next = || backlog.pop(&window, channel);
        assert!(matches!(next(), Some(RCEvent::Opened(_))));
        assert!(matches!(next(), Some(RCEvent::Eof(_))));
        let Some(RCEvent::ExitSignal {
            signal_name: Sig::Custom(name),
            error_message,
            lang_tag,
            ..
        }) = next()
        else {
            panic!("the exit signal is passed on");
        };
        assert!(next().is_none());
        for (text, limit) in [
            (name, MAX_SIGNAL_NAME),
            (error_message, MAX_SIGNAL_MESSAGE),
            (lang_tag, MAX_LANGUAGE_TAG),
        ] {
            assert!(long.starts_with(&text), "cut between characters");
            assert!(text.len() <= limit && text.len() + 3 > limit);
            assert!(text.capacity() <= limit);
        }
    }
}
