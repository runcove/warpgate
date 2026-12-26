use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use bytes::Bytes;
use russh::keys::PublicKey;
use russh::server::{Auth, ChannelOpenHandle, Handle, Msg, Session};
use russh::{Channel, ChannelId, Pty, Sig};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::*;
use warpgate_common::Secret;

use crate::common::{PtyRequest, ServerChannelId};
use crate::{DirectTCPIPParams, X11Request};

pub struct HandleWrapper(pub Handle);

impl Debug for HandleWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HandleWrapper")
    }
}

/// Carries a channel-open reply handle into the session event loop so the
/// confirmation is sent from the same task that writes channel data, keeping
/// `CHANNEL_OPEN_CONFIRMATION` ahead of the target's first bytes (#2328).
pub struct ChannelOpenHandleWrapper(pub ClientOpenReply);

impl Debug for ChannelOpenHandleWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChannelOpenHandleWrapper")
    }
}

#[derive(Debug)]
pub enum ServerHandlerEvent {
    Authenticated(HandleWrapper),
    ChannelOpenSession(ServerChannelId, ChannelOpenHandleWrapper),
    SubsystemRequest(ServerChannelId, String, oneshot::Sender<bool>),
    PtyRequest(ServerChannelId, PtyRequest, oneshot::Sender<()>),
    ShellRequest(ServerChannelId, oneshot::Sender<bool>),
    AuthPublicKey(Secret<String>, PublicKey, oneshot::Sender<Auth>),
    AuthPublicKeyOffer(Secret<String>, PublicKey, oneshot::Sender<Auth>),
    AuthPassword(Secret<String>, Secret<String>, oneshot::Sender<Auth>),
    AuthKeyboardInteractive(Secret<String>, Vec<Secret<String>>, oneshot::Sender<Auth>),
    Data(ServerChannelId, Bytes, oneshot::Sender<()>),
    ExtendedData(ServerChannelId, Bytes, u32, oneshot::Sender<()>),
    ChannelClose(ServerChannelId, oneshot::Sender<()>),
    /// The channel's input was refused (past its window or its queue): end
    /// the channel and drop the input still waiting for it.
    ChannelInputRefused(ServerChannelId, oneshot::Sender<()>),
    ChannelEof(ServerChannelId, oneshot::Sender<()>),
    WindowChangeRequest(ServerChannelId, PtyRequest, oneshot::Sender<()>),
    Signal(ServerChannelId, Sig, oneshot::Sender<()>),
    ExecRequest(ServerChannelId, Bytes, oneshot::Sender<bool>),
    ChannelOpenDirectTcpIp(ServerChannelId, DirectTCPIPParams, ChannelOpenHandleWrapper),
    ChannelOpenDirectStreamlocal(ServerChannelId, String, ChannelOpenHandleWrapper),
    EnvRequest(ServerChannelId, String, String, oneshot::Sender<()>),
    X11Request(ServerChannelId, X11Request, oneshot::Sender<bool>),
    TcpIpForward(String, u32, oneshot::Sender<bool>),
    CancelTcpIpForward(String, u32, oneshot::Sender<bool>),
    StreamlocalForward(String, oneshot::Sender<bool>),
    CancelStreamlocalForward(String, oneshot::Sender<bool>),
    AgentForward(ServerChannelId, oneshot::Sender<bool>),
    Disconnect,
}

impl ServerHandlerEvent {
    /// The already-open channel this event refers to, if any.
    /// Channel open events establish new channels and are not included.
    ///
    /// Deliberately a total match: event deferral during pending channel
    /// opens keys off this (#1459), so a new variant must explicitly decide
    /// whether it names a channel rather than silently defaulting to "no".
    pub(crate) const fn existing_channel(&self) -> Option<ServerChannelId> {
        match self {
            Self::SubsystemRequest(channel, ..)
            | Self::PtyRequest(channel, ..)
            | Self::ShellRequest(channel, ..)
            | Self::Data(channel, ..)
            | Self::ExtendedData(channel, ..)
            | Self::ChannelClose(channel, ..)
            | Self::ChannelInputRefused(channel, ..)
            | Self::ChannelEof(channel, ..)
            | Self::WindowChangeRequest(channel, ..)
            | Self::Signal(channel, ..)
            | Self::ExecRequest(channel, ..)
            | Self::EnvRequest(channel, ..)
            | Self::X11Request(channel, ..)
            | Self::AgentForward(channel, ..) => Some(*channel),
            Self::Authenticated(_)
            | Self::ChannelOpenSession(..)
            | Self::AuthPublicKey(..)
            | Self::AuthPublicKeyOffer(..)
            | Self::AuthPassword(..)
            | Self::AuthKeyboardInteractive(..)
            | Self::ChannelOpenDirectTcpIp(..)
            | Self::ChannelOpenDirectStreamlocal(..)
            | Self::TcpIpForward(..)
            | Self::CancelTcpIpForward(..)
            | Self::StreamlocalForward(..)
            | Self::CancelStreamlocalForward(..)
            | Self::Disconnect => None,
        }
    }
}

/// Each channel's input window: how much input the client may send on a
/// channel before Warpgate gives any of it back (OpenSSH's default channel
/// window). Warpgate gives window back only once the target side has taken the
/// input (written it to the target, or dropped it), so a channel whose target
/// is slow or not reading holds at most this much, and its client waits on the
/// window, as SSH intends. The connection's reader never stops for it, so the
/// connection's other channels, and a disconnect, are always seen.
pub const CHANNEL_WINDOW: u32 = 2 * 1024 * 1024;

/// Window taken back by the target is given back to the client once this much
/// has collected, rather than for every packet. Never more than the window,
/// so a client that has used its whole window always gets some back once
/// the target has taken what it sent.
const WINDOW_RETURN_BATCH: u32 = CHANNEL_WINDOW / 2;

/// What every queued input message or request costs on top of its bytes, for
/// the memory that queueing it takes.
pub const QUEUED_MESSAGE_COST: usize = 512;

/// Once this many input messages wait on one channel, the input that follows
/// is merged into one message, which is passed on as soon as one of those
/// waiting is taken. So many small writes cost about what their bytes do, and
/// a client that keeps within its window is not refused for sending them.
pub const MAX_QUEUED_MESSAGES: usize = 1024;

/// The most one channel's queued input may cost ([`QUEUED_MESSAGE_COST`]
/// included). Merging keeps a client that stays within its window well under
/// it; a channel that goes past it is closed.
pub const CHANNEL_QUEUE_LIMIT: usize = 2 * CHANNEL_WINDOW as usize;

/// The most the requests waiting on one channel for its target (one that is
/// still connecting, waiting for approval, or not taking input) may cost, each
/// its size plus [`QUEUED_MESSAGE_COST`]. Requests past it are refused.
pub const REQUEST_QUEUE_LIMIT: usize = 512 * 1024;

/// The most channels one connection may hold. A channel counts from its open
/// (for one Warpgate opens towards the client, from when it asks the client to
/// open it) until it is closed and the last of its queued input is gone, so
/// closing a channel whose input the target has not taken yet frees nothing.
pub const MAX_CHANNELS_PER_CONNECTION: usize = 128;

/// Why a channel's input was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// The client sent more than the window it was granted.
    OverWindow,
    /// The channel's queued input would cost more than [`CHANNEL_QUEUE_LIMIT`].
    QueueFull,
}

/// Gives one channel's client `amount` more window.
type WindowGrant = Arc<dyn Fn(u32) + Send + Sync>;

/// Passes input merged on a channel to the session: plain data, or extended
/// data with its code. Gives the event back when the session is gone.
type Forward = Arc<dyn Fn(Option<u32>, Bytes) -> Option<ServerHandlerEvent> + Send + Sync>;

/// Where a channel's window and its merged input go.
#[derive(Clone)]
struct Sink {
    grant: WindowGrant,
    forward: Forward,
}

/// The sink for `channel`, through the connection's russh handle and the
/// session's event queue.
fn sink_through(
    handle: Handle,
    events: UnboundedSender<ServerHandlerEvent>,
    channel: ChannelId,
) -> Sink {
    Sink {
        grant: Arc::new(move |amount| {
            // Fails only once the connection is gone, when there is no one to tell.
            let _ = handle.grant_window(channel, amount);
        }),
        forward: Arc::new(move |ext, data| {
            // Nobody waits on the reply: the session takes events in order.
            let (reply, _) = oneshot::channel();
            let channel = ServerChannelId(channel);
            let event = match ext {
                None => ServerHandlerEvent::Data(channel, data, reply),
                Some(code) => ServerHandlerEvent::ExtendedData(channel, data, code, reply),
            };
            events.send(event).err().map(|error| error.0)
        }),
    }
}

/// One of the connection's places for a channel, given back when dropped.
struct ChannelSlot(Arc<AtomicUsize>);

impl ChannelSlot {
    fn take(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count.clone())
    }
}

impl Drop for ChannelSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Input merged while a channel had [`MAX_QUEUED_MESSAGES`] waiting.
struct Staged {
    /// Extended data's code; `None` for plain data.
    ext: Option<u32>,
    data: Vec<u8>,
}

/// Input to pass on to the session, in order: plain data, or extended data
/// with its code.
type Outgoing = Vec<(Option<u32>, Bytes)>;

/// One channel's window and queue accounting.
struct WindowState {
    /// Bytes the client may still send: the window granted at open, less what
    /// it has sent, plus what has been given back since.
    remaining: u64,
    /// Bytes the target has taken that are not yet given back.
    to_return: u32,
    /// The cost of the input queued for the target and not yet taken, merged
    /// input included.
    queued_cost: usize,
    /// Input messages queued for the target and not yet taken.
    queued_messages: usize,
    /// Input that arrived while [`MAX_QUEUED_MESSAGES`] were waiting.
    staged: Option<Staged>,
    /// The cost of the requests counted towards [`REQUEST_QUEUE_LIMIT`].
    request_cost: usize,
    /// An exec, shell or subsystem request was taken: one per channel.
    started: bool,
    /// A refused request has been logged: one line per channel is enough.
    refusal_logged: bool,
    /// The target has opened the channel.
    live: bool,
    /// The target has closed the channel: input is dropped, not passed on.
    closed: bool,
    /// The channel is gone (closed by either side, or its number reused):
    /// nothing more is given back or passed on for it.
    retired: bool,
    /// Set from the first input.
    sink: Option<Sink>,
    /// Held as long as anything of the channel is: its entry, its queued input.
    /// `None` only for a channel Warpgate asked the client to open whose first
    /// input came before the open was seen to resolve: until then its
    /// [`ServerOpenPlace`] holds the place for it.
    slot: Option<ChannelSlot>,
}

impl WindowState {
    fn new(live: bool, slot: Option<ChannelSlot>) -> Self {
        Self {
            remaining: u64::from(CHANNEL_WINDOW),
            to_return: 0,
            queued_cost: 0,
            queued_messages: 0,
            staged: None,
            request_cost: 0,
            started: false,
            refusal_logged: false,
            live,
            closed: false,
            retired: false,
            sink: None,
            slot,
        }
    }

    /// Counts `data` arriving (extended data when `ext` is set). Returns what
    /// to pass on now, which is nothing when it was merged; refused when the
    /// client sent more than it was granted, or the channel's queue is full.
    fn receive(
        &mut self,
        data: &[u8],
        ext: Option<u32>,
        window: &SharedWindow,
    ) -> Result<Outgoing, Refused> {
        let bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if bytes > self.remaining {
            return Err(Refused::OverWindow);
        }
        let mut outgoing = Vec::new();
        if self.staged.is_some() || self.queued_messages >= MAX_QUEUED_MESSAGES {
            if let Some(staged) = self.staged.as_mut().filter(|staged| staged.ext == ext) {
                Self::charge(&mut self.queued_cost, data.len())?;
                staged.data.extend_from_slice(data);
            } else {
                // A message of its own: the other stream's merged input goes
                // on first.
                Self::charge(
                    &mut self.queued_cost,
                    data.len().saturating_add(QUEUED_MESSAGE_COST),
                )?;
                outgoing.extend(self.unstage(window));
                self.staged = Some(Staged {
                    ext,
                    data: data.to_vec(),
                });
            }
            self.remaining -= bytes;
            return Ok(outgoing);
        }
        Self::charge(
            &mut self.queued_cost,
            data.len().saturating_add(QUEUED_MESSAGE_COST),
        )?;
        self.remaining -= bytes;
        outgoing.push(self.message(ext, data.to_vec(), window));
        Ok(outgoing)
    }

    /// Adds `cost` to the channel's queued cost: refused, adding nothing,
    /// when that would go past [`CHANNEL_QUEUE_LIMIT`]. Every byte and every
    /// message (merged input included, from when it starts) is charged here,
    /// before it is queued.
    const fn charge(queued_cost: &mut usize, cost: usize) -> Result<(), Refused> {
        let total = queued_cost.saturating_add(cost);
        if total > CHANNEL_QUEUE_LIMIT {
            return Err(Refused::QueueFull);
        }
        *queued_cost = total;
        Ok(())
    }

    /// A queued message of `data`, whose cost is already charged.
    fn message(
        &mut self,
        ext: Option<u32>,
        data: Vec<u8>,
        window: &SharedWindow,
    ) -> (Option<u32>, Bytes) {
        self.queued_messages += 1;
        let input = QueuedInput {
            data,
            window: window.clone(),
        };
        (ext, Bytes::from_owner(input))
    }

    /// The merged input, as one message, if there is any. It was charged as
    /// a message when it started.
    fn unstage(&mut self, window: &SharedWindow) -> Option<(Option<u32>, Bytes)> {
        let staged = self.staged.take()?;
        Some(self.message(staged.ext, staged.data, window))
    }

    /// `len` bytes of queued input were taken by the target (or dropped).
    /// Returns how much window to give back now, if any.
    fn taken(&mut self, len: usize) -> Option<u32> {
        self.queued_cost = self
            .queued_cost
            .saturating_sub(len.saturating_add(QUEUED_MESSAGE_COST));
        self.queued_messages = self.queued_messages.saturating_sub(1);
        if self.queued_cost == 0 && self.live {
            // Nothing is queued ahead of the requests any more.
            self.request_cost = 0;
        }
        self.to_return = self
            .to_return
            .saturating_add(u32::try_from(len).unwrap_or(u32::MAX));
        if self.retired || self.to_return < WINDOW_RETURN_BATCH {
            return None;
        }
        let amount = std::mem::take(&mut self.to_return);
        self.remaining = self.remaining.saturating_add(u64::from(amount));
        Some(amount)
    }

    /// Passes the merged input on, once fewer than [`MAX_QUEUED_MESSAGES`]
    /// wait. Done under the channel's lock, so nothing the handler passes on
    /// can overtake it. Returns the event if the session is gone, to be
    /// dropped once the lock is released.
    fn flush(&mut self, window: &SharedWindow) -> Option<ServerHandlerEvent> {
        if self.closed || self.queued_messages >= MAX_QUEUED_MESSAGES {
            return None;
        }
        let forward = self.sink.as_ref()?.forward.clone();
        let (ext, data) = self.unstage(window)?;
        forward(ext, data)
    }

    /// A request costing `size` bytes arrives: `false` when it is refused
    /// because those already waiting cost too much. A request on a live
    /// channel with no input queued is passed on at once and is not counted.
    const fn request(&mut self, size: usize) -> bool {
        if self.live && self.queued_cost == 0 {
            return true;
        }
        let cost = size.saturating_add(QUEUED_MESSAGE_COST);
        if self.request_cost.saturating_add(cost) > REQUEST_QUEUE_LIMIT {
            return false;
        }
        self.request_cost += cost;
        true
    }

    /// The target closed the channel: merged input is dropped, and input is
    /// no longer passed on. Window still comes back for what was queued, so a
    /// client in the middle of a write is not left waiting on it.
    fn close(&mut self) {
        self.closed = true;
        if let Some(staged) = self.staged.take() {
            self.queued_cost = self
                .queued_cost
                .saturating_sub(staged.data.len().saturating_add(QUEUED_MESSAGE_COST));
        }
    }

    /// The channel is gone: as [`Self::close`], and nothing more is given back.
    fn retire(&mut self) {
        self.retired = true;
        self.close();
    }
}

/// A channel's window state, shared by the input queued on it.
type SharedWindow = Arc<Mutex<WindowState>>;

fn lock(window: &SharedWindow) -> std::sync::MutexGuard<'_, WindowState> {
    window.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Input bytes on their way to the target. Their window is given back to the
/// client once the last copy of them is dropped, which is after they were
/// written to the target (or dropped with the channel); input merged
/// meanwhile is passed on then.
struct QueuedInput {
    data: Vec<u8>,
    window: SharedWindow,
}

impl AsRef<[u8]> for QueuedInput {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for QueuedInput {
    fn drop(&mut self) {
        let mut state = lock(&self.window);
        let amount = state.taken(self.data.len());
        let undelivered = state.flush(&self.window);
        let grant = state.sink.as_ref().map(|sink| sink.grant.clone());
        drop(state);
        // Holds queued input of this channel, whose drop takes the lock.
        drop(undelivered);
        if let (Some(amount), Some(grant)) = (amount, grant) {
            grant(amount);
        }
    }
}

/// Every channel's input state on one connection, by channel number.
#[derive(Default)]
struct Channels {
    open: HashMap<u32, SharedWindow>,
    /// Channels the target closed that the client has not closed yet: input
    /// still arriving for them is dropped, and no entry is made for it. Held
    /// weakly, so that the place is given back once the queued input is gone,
    /// and retired when the client closes the channel or reuses its number.
    gone: HashMap<u32, Weak<Mutex<WindowState>>>,
    /// Opens Warpgate asked the client for that have not resolved yet, each
    /// holding its place in a [`ServerOpenPlace`].
    waiting: usize,
    /// Channels the client closed while they held no place of their own:
    /// each is one whose open, still waiting, holds its place. That open
    /// makes no entry: it puts the place into the closed channel's window
    /// while input queued on it remains (held weakly, as in `gone`), and
    /// gives it back otherwise. At most `waiting`.
    closed_before_open: HashMap<u32, Weak<Mutex<WindowState>>>,
    /// Channels counted against [`MAX_CHANNELS_PER_CONNECTION`].
    count: Arc<AtomicUsize>,
}

impl Channels {
    fn new_window(&self, live: bool) -> SharedWindow {
        Self::window_in(live, Some(ChannelSlot::take(&self.count)))
    }

    fn window_in(live: bool, slot: Option<ChannelSlot>) -> SharedWindow {
        Arc::new(Mutex::new(WindowState::new(live, slot)))
    }

    fn is_full(&self) -> bool {
        self.count.load(Ordering::SeqCst) >= MAX_CHANNELS_PER_CONNECTION
    }

    /// The channel number is free again: whatever is left of the channel
    /// that had it is retired.
    fn remove(&mut self, channel: u32) {
        if let Some(window) = self.open.remove(&channel) {
            lock(&window).retire();
        }
        if let Some(window) = self.gone.remove(&channel).and_then(|gone| gone.upgrade()) {
            lock(&window).retire();
        }
    }
}

/// Every channel's input state on one connection, keyed by channel number.
/// The handler counts input against it, and the session, which learns of a
/// channel's target opening and closing, updates it through [`Self::live`]
/// and [`Self::target_closed`]. The map lives as long as the connection's
/// handler and session, so whatever entries remain are freed with them.
#[derive(Clone, Default)]
pub struct ChannelInputs(Arc<Mutex<Channels>>);

impl ChannelInputs {
    fn channels(&self) -> std::sync::MutexGuard<'_, Channels> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The channel's input state; `None` once the target has closed it. A
    /// channel with no entry yet is one Warpgate opened towards the client
    /// (remote forwarding, X11, agent forwarding) whose first input came in
    /// before [`ServerOpenPlace::opened`]: it starts with the whole window,
    /// as russh granted it, and nothing to wait for, and its open's place,
    /// still held, counts for it until the open hands it over. With no open
    /// waiting, it is `None`.
    fn get(&self, channel: u32) -> Option<SharedWindow> {
        let mut channels = self.channels();
        if let Some(window) = channels.open.get(&channel) {
            return Some(window.clone());
        }
        if channels.gone.contains_key(&channel) {
            return None;
        }
        if channels.waiting == 0 {
            return None;
        }
        let window = Channels::window_in(true, None);
        channels.open.insert(channel, window.clone());
        Some(window)
    }

    /// Whether the connection has no place left for another channel.
    #[cfg(test)]
    pub fn is_full(&self) -> bool {
        self.channels().is_full()
    }

    /// Holds a place for a channel Warpgate is about to ask the client to
    /// open: `None` when the connection has none left. The place counts from
    /// now, so channels whose opens are still on their way count too.
    pub fn reserve(&self) -> Option<ServerOpenPlace> {
        let mut channels = self.channels();
        if channels.is_full() {
            return None;
        }
        let slot = ChannelSlot::take(&channels.count);
        channels.waiting += 1;
        Some(ServerOpenPlace {
            inputs: self.clone(),
            slot: Some(slot),
        })
    }

    /// The target opened the channel: requests are passed on from now on.
    /// Does nothing for a channel that is gone.
    pub fn live(&self, channel: u32) {
        let channels = self.channels();
        if let Some(window) = channels.open.get(&channel) {
            let mut window = lock(window);
            window.live = true;
            // What was queued for the target has been replayed to it.
            window.request_cost = 0;
        }
    }

    /// The target closed the channel (or its input was refused): the input
    /// still queued and arriving for it is dropped, and its place is given
    /// back once the queued input is gone, without waiting for the client's
    /// close. This never creates an entry: the client's close may already have
    /// removed it, and one made now would outlive the channel.
    pub fn target_closed(&self, channel: u32) {
        let mut channels = self.channels();
        if let Some(window) = channels.open.remove(&channel) {
            lock(&window).close();
            channels.gone.insert(channel, Arc::downgrade(&window));
        }
    }

    /// As [`Self::opened_channel`], for a test that has no russh channel id.
    #[cfg(test)]
    pub fn opened(&self, channel: u32) -> bool {
        self.open(channel)
    }

    /// A channel with this number was just opened by the client: `false`
    /// when the connection has no place left for it. Otherwise replaces any
    /// state left by an earlier channel of the same number, so the new one
    /// starts with a fresh window, and input still queued for the old one
    /// gives nothing back to the new one.
    pub fn opened_channel(&self, channel: ChannelId) -> bool {
        self.open(u32::from(channel))
    }

    fn open(&self, channel: u32) -> bool {
        let mut channels = self.channels();
        if channels.is_full() {
            return false;
        }
        channels.remove(channel);
        let window = channels.new_window(false);
        channels.open.insert(channel, window);
        true
    }

    /// The client closed the channel, or its open was refused: input still
    /// queued for it gives no window back, and the channel is forgotten. A
    /// channel holding no place yet is one Warpgate opened whose open still
    /// holds it: that open is told to give it back.
    pub fn close(&self, channel: u32) {
        let mut channels = self.channels();
        let window = match (channels.open.get(&channel), channels.gone.get(&channel)) {
            (Some(window), _) => Some(Some(window.clone())),
            (None, Some(gone)) => gone.upgrade().map(Some),
            (None, None) => Some(None),
        };
        // `None`: a dead gone entry, which had a place of its own.
        if let Some(window) = window {
            let holds_place = window.as_ref().is_some_and(|w| lock(w).slot.is_some());
            if !holds_place && channels.closed_before_open.len() < channels.waiting {
                let weak = window.as_ref().map_or_else(Weak::new, Arc::downgrade);
                channels.closed_before_open.insert(channel, weak);
            }
        }
        channels.remove(channel);
    }
}

/// The place held for one channel Warpgate asked the client to open. It
/// belongs to that open alone: it goes to the channel once the client
/// confirms the open ([`Self::opened`]), and back to the connection if the
/// client refuses it or the connection ends ([`Drop`]), once either way.
pub struct ServerOpenPlace {
    inputs: ChannelInputs,
    slot: Option<ChannelSlot>,
}

impl ServerOpenPlace {
    /// The client confirmed the open as `channel`.
    pub fn opened(self, channel: ChannelId) {
        self.opened_number(u32::from(channel));
    }

    fn opened_number(mut self, channel: u32) {
        let Some(slot) = self.slot.take() else {
            return;
        };
        let mut channels = self.inputs.channels();
        channels.waiting = channels.waiting.saturating_sub(1);
        let closed = channels.closed_before_open.remove(&channel);
        if channels.waiting == 0 {
            channels.closed_before_open.clear();
        }
        if let Some(closed) = closed {
            // The client closed it already: it counts while input queued on
            // it remains, and nothing is left to count otherwise.
            drop(channels);
            if let Some(window) = closed.upgrade() {
                lock(&window).slot.get_or_insert(slot);
            } else {
                drop(slot);
            }
            return;
        }
        if let Some(gone) = channels.gone.get(&channel) {
            // Its input was refused before now: as for any channel the target
            // closed, it counts while its queued input remains.
            if let Some(window) = gone.upgrade() {
                lock(&window).slot.get_or_insert(slot);
            }
            return;
        }
        if let Some(window) = channels.open.get(&channel) {
            let mut state = lock(window);
            if state.slot.is_none() {
                // Its first input came in first.
                state.slot = Some(slot);
                return;
            }
        }
        channels.remove(channel);
        let window = Channels::window_in(true, Some(slot));
        channels.open.insert(channel, window);
    }
}

impl Drop for ServerOpenPlace {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let mut channels = self.inputs.channels();
            channels.waiting = channels.waiting.saturating_sub(1);
            if channels.waiting == 0 {
                channels.closed_before_open.clear();
            }
            drop(channels);
            drop(slot);
        }
    }
}

/// The client's answer to a channel open Warpgate asked for, as the session
/// sees it: the channel, or an error (a timeout after `timeout` included).
/// `id` names the channel. The place is held until the client really
/// answers, past the session's timeout if need be: a late confirmation still
/// opens a channel, which counts whether the session waits for it or not.
pub async fn server_open_answer<C: Send + 'static>(
    place: ServerOpenPlace,
    open: impl Future<Output = Result<C, russh::Error>> + Send + 'static,
    id: fn(&C) -> ChannelId,
    timeout: std::time::Duration,
) -> Result<C, russh::Error> {
    let mut open = Box::pin(open);
    match tokio::time::timeout(timeout, &mut open).await {
        Ok(result) => {
            // A refused open gives the place back as `place` drops.
            if let Ok(channel) = &result {
                place.opened(id(channel));
            }
            result
        }
        Err(elapsed) => {
            tokio::spawn(async move {
                if let Ok(channel) = open.await {
                    place.opened(id(&channel));
                }
            });
            Err(elapsed.into())
        }
    }
}

/// The reply to a client's channel open. A refused open (or one dropped
/// unanswered, which russh refuses) gives the channel's place back at once:
/// the client never closes a channel whose open failed.
pub struct ClientOpenReply {
    reply: Option<ChannelOpenHandle>,
    inputs: ChannelInputs,
    channel: u32,
}

impl ClientOpenReply {
    pub(crate) const fn new(reply: ChannelOpenHandle, inputs: ChannelInputs, channel: u32) -> Self {
        Self {
            reply: Some(reply),
            inputs,
            channel,
        }
    }

    pub async fn accept(mut self) {
        if let Some(reply) = self.reply.take() {
            reply.accept().await;
        }
    }

    pub async fn reject(mut self, reason: russh::ChannelOpenFailure) {
        if let Some(reply) = self.reply.take() {
            // Before the client hears of it, and so before it can reuse the number.
            self.inputs.close(self.channel);
            reply.reject(reason).await;
        }
    }
}

impl Drop for ClientOpenReply {
    fn drop(&mut self) {
        if self.reply.is_some() {
            self.inputs.close(self.channel);
        }
    }
}

/// What came of input arriving on a channel.
enum Received {
    /// Pass these on, in order (none when the input was merged): the bytes
    /// give their window back once dropped.
    Input(Outgoing),
    /// Drop it: empty, or the channel is closed.
    Dropped,
    /// Drop it and close the channel.
    Refused(Refused),
}

/// Counts `data` arriving on a channel against its window and queue.
fn receive_input(
    window: Option<&SharedWindow>,
    data: &[u8],
    ext: Option<u32>,
    sink: impl FnOnce() -> Sink,
) -> Received {
    let Some(window) = window else {
        return Received::Dropped;
    };
    let mut state = lock(window);
    // An empty data message carries nothing and uses no window; queued, it
    // would only take memory.
    if data.is_empty() || state.closed {
        return Received::Dropped;
    }
    if state.sink.is_none() {
        state.sink = Some(sink());
    }
    match state.receive(data, ext, window) {
        Ok(outgoing) => Received::Input(outgoing),
        Err(refused) => Received::Refused(refused),
    }
}

/// The input merged on a channel, as one message to pass on before anything
/// else of the channel's.
fn unstage(window: Option<&SharedWindow>) -> Option<(Option<u32>, Bytes)> {
    let window = window?;
    let mut state = lock(window);
    if state.closed {
        return None;
    }
    state.unstage(window)
}

pub struct ServerHandler {
    pub event_tx: UnboundedSender<ServerHandlerEvent>,
    /// Optional custom banner shown to the client during authentication.
    pub banner: Option<String>,
    /// Per channel, the input window and queue (see [`CHANNEL_WINDOW`]).
    pub channel_inputs: ChannelInputs,
    /// Gives window back to the client; set from the first channel input.
    window_handle: Option<Handle>,
}

#[derive(thiserror::Error, Debug)]
pub enum ServerHandlerError {
    #[error("channel disconnected")]
    ChannelSend,
}

impl ServerHandler {
    pub const fn new(
        event_tx: UnboundedSender<ServerHandlerEvent>,
        banner: Option<String>,
        channel_inputs: ChannelInputs,
    ) -> Self {
        Self {
            event_tx,
            banner,
            channel_inputs,
            window_handle: None,
        }
    }

    /// Counts client input on `channel` against its window and queue, and
    /// passes on what is to go to the target now: nothing when it was merged
    /// (it goes on once the channel's queue has room), dropped (empty, or the
    /// channel is closed), or refused, in which case the channel is closed.
    async fn input(
        &self,
        channel: ChannelId,
        data: &[u8],
        ext: Option<u32>,
        handle: Handle,
    ) -> Result<(), ServerHandlerError> {
        let window = self.channel_inputs.get(u32::from(channel));
        let events = self.event_tx.clone();
        let received = receive_input(window.as_ref(), data, ext, || {
            sink_through(handle, events, channel)
        });
        match received {
            Received::Input(outgoing) => {
                for (ext, data) in outgoing {
                    self.pass_on(channel, ext, data).await?;
                }
                Ok(())
            }
            Received::Dropped => Ok(()),
            Received::Refused(refused) => {
                warn!(
                    channel = u32::from(channel),
                    ?refused,
                    "Closing the channel: its input was refused"
                );
                self.close_for_input(channel).await
            }
        }
    }

    /// Passes input on to the session, and waits until it has taken it.
    async fn pass_on(
        &self,
        channel: ChannelId,
        ext: Option<u32>,
        data: Bytes,
    ) -> Result<(), ServerHandlerError> {
        let channel = ServerChannelId(channel);
        let (tx, rx) = oneshot::channel();
        self.send_event(match ext {
            None => ServerHandlerEvent::Data(channel, data, tx),
            Some(code) => ServerHandlerEvent::ExtendedData(channel, data, code, tx),
        })?;
        let _ = rx.await;
        Ok(())
    }

    /// Passes on the input merged on `channel`, if any, so that what the
    /// client sends next on it (EOF, close, a request) stays behind it.
    async fn flush_input(&self, channel: ChannelId) -> Result<(), ServerHandlerError> {
        let window = self.channel_inputs.get(u32::from(channel));
        if let Some((ext, data)) = unstage(window.as_ref()) {
            self.pass_on(channel, ext, data).await?;
        }
        Ok(())
    }

    /// The connection's handle, to give window back through. Taken before
    /// any await: `Session` is not `Sync`, so a reference to it cannot be
    /// held across one.
    fn input_handle(&mut self, session: &Session) -> Handle {
        self.window_handle
            .get_or_insert_with(|| session.handle())
            .clone()
    }

    /// Before a request on `channel` goes to the session: `false` when the
    /// request is refused, because the requests already waiting for the
    /// target cost too much with it (`size` bytes), or because it would start
    /// a second exec, shell or subsystem (`starts`) on the channel. Only once
    /// it is admitted is the input merged before it passed on: a refused
    /// request passes nothing on.
    async fn admit_request(
        &self,
        channel: ChannelId,
        kind: &'static str,
        size: usize,
        starts: bool,
    ) -> Result<bool, ServerHandlerError> {
        if !self.decide_request(channel, kind, size, starts) {
            return Ok(false);
        }
        self.flush_input(channel).await?;
        Ok(true)
    }

    /// Whether a request on `channel` is admitted: see [`Self::admit_request`].
    fn decide_request(
        &self,
        channel: ChannelId,
        kind: &'static str,
        size: usize,
        starts: bool,
    ) -> bool {
        let Some(window) = self.channel_inputs.get(u32::from(channel)) else {
            return false;
        };
        let mut window = lock(&window);
        if starts && window.started {
            debug!(
                channel = u32::from(channel),
                request = kind,
                "Refusing a second exec, shell or subsystem on one channel"
            );
            return false;
        }
        if !window.request(size) {
            if !std::mem::replace(&mut window.refusal_logged, true) {
                warn!(
                    channel = u32::from(channel),
                    request = kind,
                    "Refusing requests: those waiting for the target take too much memory"
                );
            }
            return false;
        }
        if starts {
            window.started = true;
        }
        true
    }

    /// A channel the client opens takes one of the connection's places:
    /// `None` (the open refused) when none is left.
    async fn open_reply(
        &self,
        channel: ChannelId,
        reply: ChannelOpenHandle,
    ) -> Option<ChannelOpenHandleWrapper> {
        if !self.channel_inputs.opened_channel(channel) {
            warn!(
                channel = u32::from(channel),
                "Refusing a channel open: the connection has too many channels"
            );
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return None;
        }
        Some(ChannelOpenHandleWrapper(ClientOpenReply::new(
            reply,
            self.channel_inputs.clone(),
            u32::from(channel),
        )))
    }

    /// Closes only this channel: input still arriving for it is dropped at
    /// once from now on, and the session ends the channel at the target
    /// without waiting for the input queued before.
    async fn close_for_input(&self, channel: ChannelId) -> Result<(), ServerHandlerError> {
        self.channel_inputs.target_closed(u32::from(channel));
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::ChannelInputRefused(
            ServerChannelId(channel),
            tx,
        ))?;
        let _ = rx.await;
        Ok(())
    }

    fn send_event(&self, event: ServerHandlerEvent) -> Result<(), ServerHandlerError> {
        self.event_tx
            .send(event)
            .map_err(|_| ServerHandlerError::ChannelSend)
    }
}

impl russh::server::Handler for ServerHandler {
    type Error = anyhow::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(self.banner.clone())
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        let handle = session.handle();
        self.send_event(ServerHandlerEvent::Authenticated(HandleWrapper(handle)))?;
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(reply) = self.open_reply(channel.id(), reply).await else {
            return Ok(());
        };
        self.send_event(ServerHandlerEvent::ChannelOpenSession(
            ServerChannelId(channel.id()),
            reply,
        ))?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self
            .admit_request(channel, "subsystem", name.len(), true)
            .await?
        {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let name = name.to_string();
        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::SubsystemRequest(
            ServerChannelId(channel),
            name,
            tx,
        ))?;

        if rx.await.unwrap_or(false) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }

        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Each mode is a byte and a u32 on the wire.
        let size = term.len().saturating_add(modes.len().saturating_mul(5));
        if !self.admit_request(channel, "pty", size, false).await? {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let term = term.to_string();
        let modes = modes
            .iter()
            .take_while(|x| (x.0 as u8) > 0 && (x.0 as u8) < 160)
            .map(Clone::clone)
            .collect();

        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::PtyRequest(
            ServerChannelId(channel),
            PtyRequest {
                term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                modes,
            },
            tx,
        ))?;

        let _ = rx.await;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.admit_request(channel, "shell", 0, true).await? {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::ShellRequest(
            ServerChannelId(channel),
            tx,
        ))?;

        if rx.await.unwrap_or(false) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }

        Ok(())
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let user = Secret::new(user.to_string());
        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::AuthPublicKeyOffer(
            user,
            offer.public_key.clone(),
            tx,
        ))?;

        Ok(rx.await.unwrap_or_else(|_| Auth::reject()))
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let user = Secret::new(user.to_string());
        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::AuthPublicKey(
            user,
            key.public_key.clone(),
            tx,
        ))?;

        let result = rx.await.unwrap_or(Auth::UnsupportedMethod);
        Ok(result)
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let user = Secret::new(user.to_string());
        let password = Secret::new(password.to_string());

        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::AuthPassword(user, password, tx))?;

        let result = rx.await.unwrap_or(Auth::UnsupportedMethod);
        Ok(result)
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let user = Secret::new(user.to_string());
        let response = response.map_or_default(|response| {
            response
                .filter_map(|b| String::from_utf8(b.to_vec()).ok())
                .map(Secret::new)
                .collect::<Vec<_>>()
        });

        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::AuthKeyboardInteractive(
            user, response, tx,
        ))?;

        let result = rx.await.unwrap_or(Auth::UnsupportedMethod);
        Ok(result)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let handle = self.input_handle(session);
        Ok(self.input(channel, data, None, handle).await?)
    }

    async fn extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let handle = self.input_handle(session);
        Ok(self.input(channel, data, Some(code), handle).await?)
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // The input merged before the close goes to the target ahead of it.
        self.flush_input(channel).await?;
        self.channel_inputs.close(u32::from(channel));
        let channel = ServerChannelId(channel);
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::ChannelClose(channel, tx))?;
        let _ = rx.await;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self
            .admit_request(channel, "window change", 16, false)
            .await?
        {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::WindowChangeRequest(
            ServerChannelId(channel),
            PtyRequest {
                term: "".into(),
                col_width,
                row_height,
                pix_width,
                pix_height,
                modes: vec![],
            },
            tx,
        ))?;
        let _ = rx.await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.flush_input(channel).await?;
        let channel = ServerChannelId(channel);
        let (tx, rx) = oneshot::channel();

        self.event_tx
            .send(ServerHandlerEvent::ChannelEof(channel, tx))
            .map_err(|_| ServerHandlerError::ChannelSend)?;

        let _ = rx.await;
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal_name: russh::Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let size = format!("{signal_name:?}").len();
        if !self.admit_request(channel, "signal", size, false).await? {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::Signal(
            ServerChannelId(channel),
            signal_name,
            tx,
        ))?;
        let _ = rx.await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self
            .admit_request(channel, "exec", data.len(), true)
            .await?
        {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let data = Bytes::from(data.to_vec());
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::ExecRequest(
            ServerChannelId(channel),
            data,
            tx,
        ))?;

        if rx.await.unwrap_or(false) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }

        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let size = variable_name.len().saturating_add(variable_value.len());
        if !self.admit_request(channel, "env", size, false).await? {
            return Ok(());
        }
        let variable_name = variable_name.to_string();
        let variable_value = variable_value.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::EnvRequest(
            ServerChannelId(channel),
            variable_name,
            variable_value,
            tx,
        ))?;
        let _ = rx.await;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let host_to_connect = host_to_connect.to_string();
        let originator_address = originator_address.to_string();
        let Some(reply) = self.open_reply(channel.id(), reply).await else {
            return Ok(());
        };
        self.send_event(ServerHandlerEvent::ChannelOpenDirectTcpIp(
            ServerChannelId(channel.id()),
            DirectTCPIPParams {
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
            },
            reply,
        ))?;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let socket_path = socket_path.to_string();
        let Some(reply) = self.open_reply(channel.id(), reply).await else {
            return Ok(());
        };
        self.send_event(ServerHandlerEvent::ChannelOpenDirectStreamlocal(
            ServerChannelId(channel.id()),
            socket_path,
            reply,
        ))?;
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        single_conection: bool,
        x11_auth_protocol: &str,
        x11_auth_cookie: &str,
        x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let size = x11_auth_protocol
            .len()
            .saturating_add(x11_auth_cookie.len());
        if !self.admit_request(channel, "x11", size, false).await? {
            return Ok(());
        }
        let x11_auth_protocol = x11_auth_protocol.to_string();
        let x11_auth_cookie = x11_auth_cookie.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::X11Request(
            ServerChannelId(channel),
            X11Request {
                single_conection,
                x11_auth_protocol,
                x11_auth_cookie,
                x11_screen_number,
            },
            tx,
        ))?;
        if rx.await.unwrap_or(false) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let address = address.to_string();
        let port = *port;
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::TcpIpForward(address, port, tx))?;
        let allowed = rx.await.unwrap_or(false);
        if allowed {
            session.request_success();
        } else {
            session.request_failure();
        }
        Ok(allowed)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let address = address.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::CancelTcpIpForward(address, port, tx))?;
        let allowed = rx.await.unwrap_or(false);
        if allowed {
            session.request_success();
        } else {
            session.request_failure();
        }
        Ok(allowed)
    }

    async fn streamlocal_forward(
        &mut self,
        socket_path: &str,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let socket_path = socket_path.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::StreamlocalForward(socket_path, tx))?;
        let allowed = rx.await.unwrap_or(false);
        if allowed {
            session.request_success();
        } else {
            session.request_failure();
        }
        Ok(allowed)
    }

    async fn cancel_streamlocal_forward(
        &mut self,
        socket_path: &str,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let socket_path = socket_path.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::CancelStreamlocalForward(
            socket_path,
            tx,
        ))?;
        let allowed = rx.await.unwrap_or(false);
        if allowed {
            session.request_success();
        } else {
            session.request_failure();
        }
        Ok(allowed)
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if !self
            .admit_request(channel, "agent forwarding", 0, false)
            .await?
        {
            return Ok(false);
        }
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::AgentForward(
            ServerChannelId(channel),
            tx,
        ))?;
        Ok(rx.await.unwrap_or(false))
    }
}

impl Drop for ServerHandler {
    fn drop(&mut self) {
        debug!("Dropped");
        let _ = self.event_tx.send(ServerHandlerEvent::Disconnect);
    }
}

impl Debug for ServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ServerHandler")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Window grants recorded instead of sent.
    type Grants = Arc<Mutex<Vec<u32>>>;
    /// Merged input passed on from a drop, recorded (and held) instead of sent.
    type Forwarded = Arc<Mutex<Vec<(Option<u32>, Bytes)>>>;

    /// One channel's window, with its grants and merged input recorded.
    struct Fixture {
        window: SharedWindow,
        grants: Grants,
        forwarded: Forwarded,
    }

    impl Fixture {
        fn new(live: bool) -> Self {
            Self::of(Channels::default().new_window(live))
        }

        fn of(window: SharedWindow) -> Self {
            Self {
                window,
                grants: Grants::default(),
                forwarded: Forwarded::default(),
            }
        }

        fn sink(&self) -> Sink {
            let grants = self.grants.clone();
            let forwarded = self.forwarded.clone();
            Sink {
                grant: Arc::new(move |amount| grants.lock().unwrap().push(amount)),
                forward: Arc::new(move |ext, data| {
                    forwarded.lock().unwrap().push((ext, data));
                    None
                }),
            }
        }

        fn receive(&self, data: &[u8]) -> Received {
            receive_input(Some(&self.window), data, None, || self.sink())
        }

        /// What `data` passes on now; panics when it is dropped or refused.
        fn pass(&self, data: &[u8]) -> Vec<Bytes> {
            match self.receive(data) {
                Received::Input(outgoing) => outgoing.into_iter().map(|(_, d)| d).collect(),
                Received::Dropped => panic!("dropped"),
                Received::Refused(refused) => panic!("refused: {refused:?}"),
            }
        }

        /// As [`Self::pass`], for input that is passed on as one message.
        fn one(&self, data: &[u8]) -> Bytes {
            let mut passed = self.pass(data);
            assert_eq!(passed.len(), 1, "passed on as one message");
            passed.remove(0)
        }

        fn state(&self) -> std::sync::MutexGuard<'_, WindowState> {
            lock(&self.window)
        }
    }

    /// Window comes back only once the input is dropped (taken by the
    /// target), and in batches of half the window.
    #[test]
    fn window_is_given_back_once_the_input_is_taken() {
        let f = Fixture::new(true);
        let half = vec![0; WINDOW_RETURN_BATCH as usize];
        let first = f.one(&half);
        let second = f.one(&half);
        assert!(f.grants.lock().unwrap().is_empty(), "nothing taken yet");
        assert!(matches!(
            f.receive(b"x"),
            Received::Refused(Refused::OverWindow)
        ));

        let copy = first.clone();
        drop(first);
        assert!(
            f.grants.lock().unwrap().is_empty(),
            "a copy is still queued"
        );
        drop(copy);
        assert_eq!(*f.grants.lock().unwrap(), [WINDOW_RETURN_BATCH]);
        drop(second);
        assert_eq!(f.grants.lock().unwrap().len(), 2);
        assert_eq!(f.state().remaining, u64::from(CHANNEL_WINDOW));
    }

    /// Empty data, data for a channel that is gone, and data for a channel
    /// the target closed are dropped without using any window or queue.
    #[test]
    fn empty_input_and_input_for_a_closed_channel_are_dropped() {
        let f = Fixture::new(true);
        assert!(matches!(f.receive(b""), Received::Dropped));
        assert_eq!(f.state().queued_cost, 0);
        f.state().retire();
        assert!(matches!(f.receive(b"data"), Received::Dropped));
        assert_eq!(f.state().remaining, u64::from(CHANNEL_WINDOW));
        assert!(matches!(
            receive_input(None, b"data", None, || f.sink()),
            Received::Dropped
        ));
    }

    /// Past [`MAX_QUEUED_MESSAGES`] waiting, small messages are merged into
    /// one, which is passed on once one of those waiting is taken; every byte
    /// goes on in order, and the client, within its window, is never refused.
    #[test]
    fn small_messages_past_the_limit_are_merged_and_passed_on_in_order() {
        let f = Fixture::new(true);
        let sent: Vec<u8> = (0..MAX_QUEUED_MESSAGES + 5_000)
            .map(|i| i.to_le_bytes()[0])
            .collect();
        let mut queued = Vec::new();
        for byte in &sent {
            queued.extend(f.pass(std::slice::from_ref(byte)));
        }
        assert_eq!(queued.len(), MAX_QUEUED_MESSAGES);
        assert!(f.forwarded.lock().unwrap().is_empty(), "nothing taken yet");
        assert!(
            f.state().queued_cost <= sent.len() + (MAX_QUEUED_MESSAGES + 1) * QUEUED_MESSAGE_COST
        );

        let mut arrived: Vec<u8> = queued.iter().flat_map(|d| d.to_vec()).collect();
        drop(queued.remove(0));
        let merged = std::mem::take(&mut *f.forwarded.lock().unwrap());
        assert_eq!(merged.len(), 1, "the rest goes on as one message");
        assert_eq!(merged[0].1.len(), 5_000);
        arrived.extend(merged.iter().flat_map(|(_, d)| d.to_vec()));
        assert!(arrived == sent, "the bytes arrive in the order sent");

        // Input after the merged message goes behind it, not around it.
        assert!(f.pass(b"later").is_empty(), "merged behind the queue");
        drop(queued);
        drop(merged);
        let rest = std::mem::take(&mut *f.forwarded.lock().unwrap());
        assert_eq!(rest.len(), 1);
        assert_eq!(&rest[0].1[..], b"later");
        drop(rest);
        assert_eq!(f.state().queued_cost, 0);
        assert_eq!(f.state().queued_messages, 0);
    }

    /// Requests are charged by their size while they wait for the target (not
    /// yet opened, or input queued ahead of them); on a live channel with
    /// nothing queued they pass and are not counted.
    #[test]
    fn requests_are_charged_by_size_while_they_wait() {
        let inputs = ChannelInputs::default();
        assert!(inputs.opened(1));
        let f = Fixture::of(inputs.get(1).unwrap());
        let half = REQUEST_QUEUE_LIMIT / 2 - QUEUED_MESSAGE_COST;
        assert!(f.state().request(half));
        assert!(f.state().request(half));
        assert!(!f.state().request(1), "past the limit");

        inputs.live(1);
        assert!(
            f.state().request(REQUEST_QUEUE_LIMIT),
            "replayed: passed on"
        );
        assert_eq!(f.state().request_cost, 0);

        let queued = f.one(b"data");
        assert!(f.state().request(half));
        assert!(f.state().request(half));
        assert!(!f.state().request(1), "behind queued input");
        drop(queued);
        assert!(f.state().request(half), "the queue drained");
    }

    /// Input still queued for a closed channel gives nothing back, not even to
    /// a new channel that reuses its number.
    #[test]
    fn a_closed_or_reused_channel_gets_no_window_back() {
        let inputs = ChannelInputs::default();
        assert!(inputs.opened(1));
        let old_channel = Fixture::of(inputs.get(1).unwrap());
        let old = old_channel.one(&vec![0; CHANNEL_WINDOW as usize]);
        inputs.close(1);
        assert!(inputs.opened(1));
        let reused_channel = Fixture::of(inputs.get(1).unwrap());
        let reused = reused_channel.one(&vec![0; CHANNEL_WINDOW as usize]);
        drop(old);
        assert!(old_channel.grants.lock().unwrap().is_empty());
        drop(reused);
        assert_eq!(*reused_channel.grants.lock().unwrap(), [CHANNEL_WINDOW]);

        // A reused number without a close in between (the client's close
        // raced the open) retires the old state as well.
        let first = Fixture::of(inputs.get(1).unwrap()).one(b"abc");
        assert!(inputs.opened(1));
        drop(first);
        assert_eq!(
            lock(&inputs.get(1).unwrap()).remaining,
            u64::from(CHANNEL_WINDOW)
        );
    }

    /// The target's close drops later input and makes no entry for it; the
    /// client's close forgets the channel; neither creates an entry.
    #[test]
    fn closes_drop_input_and_leave_no_entry() {
        let inputs = ChannelInputs::default();
        assert!(inputs.opened(1));
        inputs.target_closed(1);
        assert!(inputs.get(1).is_none(), "input after the target's close");
        inputs.close(1);
        inputs.target_closed(1);
        inputs.live(1);
        let channels = inputs.channels();
        assert!(channels.open.is_empty() && channels.gone.is_empty());
    }

    /// A connection holds at most [`MAX_CHANNELS_PER_CONNECTION`] channels. A
    /// closed channel keeps its place while input queued on it remains; the
    /// target's close gives it back as well.
    #[test]
    fn channels_count_until_their_last_queued_input_is_gone() {
        let inputs = ChannelInputs::default();
        let max = u32::try_from(MAX_CHANNELS_PER_CONNECTION).unwrap();
        for channel in 0..max {
            assert!(inputs.opened(channel));
        }
        assert!(inputs.is_full());
        assert!(!inputs.opened(max), "past the cap");

        let held = Fixture::of(inputs.get(0).unwrap()).one(b"queued");
        inputs.close(0);
        assert!(!inputs.opened(max), "the closed channel's input is queued");
        drop(held);
        assert!(inputs.opened(max), "its input is gone");

        assert!(!inputs.opened(max + 1));
        inputs.target_closed(1);
        assert!(inputs.opened(max + 1), "the target's close gives it back");
    }

    /// Input queued when the target closes still gives its window back once
    /// dropped, so a client in the middle of a write finishes it; once the
    /// client closes the channel (or reuses its number) nothing more comes back.
    #[test]
    fn the_targets_close_still_gives_queued_input_its_window_back() {
        let inputs = ChannelInputs::default();
        assert!(inputs.opened(1));
        let f = Fixture::of(inputs.get(1).unwrap());
        let queued = f.one(&vec![0; CHANNEL_WINDOW as usize]);
        inputs.target_closed(1);
        drop(queued);
        assert_eq!(*f.grants.lock().unwrap(), [CHANNEL_WINDOW]);

        assert!(inputs.opened(2));
        let g = Fixture::of(inputs.get(2).unwrap());
        let queued = g.one(&vec![0; CHANNEL_WINDOW as usize]);
        inputs.target_closed(2);
        inputs.close(2);
        drop(queued);
        assert!(g.grants.lock().unwrap().is_empty(), "closed by the client");
    }

    /// Switching between plain and extended data while input is merged
    /// starts a new message each time; those messages count against the
    /// channel's limit like any other, so the queue never costs more than
    /// [`CHANNEL_QUEUE_LIMIT`]: the channel is refused first.
    #[test]
    fn switching_streams_while_merging_stays_within_the_limit() {
        let f = Fixture::new(true);
        let mut queued: Vec<Bytes> = (0..MAX_QUEUED_MESSAGES)
            .flat_map(|_| f.pass(b"q"))
            .collect();
        let mut refused = false;
        for i in 0..20_000_u32 {
            let ext = (i % 2 == 1).then_some(1);
            match receive_input(Some(&f.window), b"x", ext, || f.sink()) {
                Received::Input(outgoing) => queued.extend(outgoing.into_iter().map(|(_, d)| d)),
                Received::Refused(Refused::QueueFull) => {
                    refused = true;
                    break;
                }
                Received::Refused(other) => unreachable!("refused: {other:?}"),
                Received::Dropped => unreachable!("dropped"),
            }
            let cost = f.state().queued_cost;
            assert!(
                cost <= CHANNEL_QUEUE_LIMIT,
                "queued cost {cost} past the limit after {i} switches"
            );
        }
        assert!(refused, "the channel is refused once it reaches the limit");
        drop(queued);
    }

    /// The session's side of [`ServerHandler::pass_on`]: takes every event at
    /// once and holds the input it is given, as a target that is not reading.
    fn holding_session() -> (UnboundedSender<ServerHandlerEvent>, Arc<Mutex<Vec<Bytes>>>) {
        let (event_tx, mut events) = tokio::sync::mpsc::unbounded_channel();
        let held = Arc::new(Mutex::new(Vec::new()));
        let keep = held.clone();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    ServerHandlerEvent::Data(_, data, reply)
                    | ServerHandlerEvent::ExtendedData(_, data, _, reply) => {
                        keep.lock().unwrap().push(data);
                        let _ = reply.send(());
                    }
                    _ => {}
                }
            }
        });
        (event_tx, held)
    }

    fn channel_id(number: u32) -> ChannelId {
        use russh::keys::ssh_encoding::{Decode, Decoder};
        let bytes = number.to_be_bytes();
        let mut decoder = Decoder::from_bytes(&bytes).unwrap();
        ChannelId::decode(&mut decoder).unwrap()
    }

    /// A refused request passes on nothing: input merged before it stays
    /// merged, so one byte then a refused request, over and over, adds no
    /// queued message and the queue stays within [`CHANNEL_QUEUE_LIMIT`].
    #[tokio::test]
    async fn a_refused_request_passes_no_input_on() {
        let inputs = ChannelInputs::default();
        assert!(inputs.opened(1));
        let (event_tx, held) = holding_session();
        let handler = ServerHandler::new(event_tx, None, inputs.clone());
        let f = Fixture::of(inputs.get(1).unwrap());
        let queued: Vec<Bytes> = (0..MAX_QUEUED_MESSAGES)
            .flat_map(|_| f.pass(b"q"))
            .collect();
        let channel = channel_id(1);
        while handler
            .admit_request(channel, "env", 1024, false)
            .await
            .unwrap()
        {}
        for i in 0..20_000 {
            assert!(f.pass(b"x").is_empty(), "merged behind the queue");
            assert!(
                !handler
                    .admit_request(channel, "env", 1024, false)
                    .await
                    .unwrap()
            );
            let cost = f.state().queued_cost;
            assert!(
                cost <= CHANNEL_QUEUE_LIMIT,
                "queued cost {cost} past the limit after {i} refused requests"
            );
        }
        assert!(held.lock().unwrap().is_empty(), "nothing passed on");
        drop(queued);
        let merged = std::mem::take(&mut *f.forwarded.lock().unwrap());
        assert_eq!(merged.len(), 1, "the merged bytes go on as one message");
        assert_eq!(merged.first().unwrap().1.len(), 20_000);
    }

    /// The session asks the client to open a channel, and the client
    /// confirms it: `false` when the connection refuses the open.
    fn target_open(inputs: &ChannelInputs, channel: u32) -> bool {
        inputs
            .reserve()
            .map(|place| place.opened_number(channel))
            .is_some()
    }

    /// Channels Warpgate opens towards the client count from their open, so
    /// the connection never holds more than [`MAX_CHANNELS_PER_CONNECTION`]:
    /// opens past it are refused, and input on them makes no entry.
    #[test]
    fn channels_warpgate_opens_count_from_their_open() {
        let inputs = ChannelInputs::default();
        let max = u32::try_from(MAX_CHANNELS_PER_CONNECTION).unwrap();
        let opened = (0..max + 72)
            .filter(|channel| target_open(&inputs, *channel))
            .count();
        // The client sends on every channel it was asked to open.
        let mut taken = 0;
        for window in (0..max + 72).filter_map(|channel| inputs.get(channel)) {
            drop(Fixture::of(window).one(b"x"));
            taken += 1;
        }
        assert_eq!(opened, MAX_CHANNELS_PER_CONNECTION, "opens past the cap");
        let count = inputs.channels().count.load(Ordering::SeqCst);
        assert_eq!(count, MAX_CHANNELS_PER_CONNECTION, "channels counted");
        assert_eq!(taken, MAX_CHANNELS_PER_CONNECTION, "input taken");
    }

    /// A place held for an open is used once: by the channel's first input
    /// if it comes before the open resolves, or by the open. An open that
    /// fails gives its place back; input on a channel with no place makes no
    /// entry.
    #[test]
    fn a_held_place_is_used_once_and_given_back_if_the_open_fails() {
        let inputs = ChannelInputs::default();
        let count = |inputs: &ChannelInputs| inputs.channels().count.load(Ordering::SeqCst);
        let early = inputs.reserve().unwrap();
        let failed = inputs.reserve().unwrap();
        assert_eq!(count(&inputs), 2, "held from the open");
        let input = Fixture::of(inputs.get(7).unwrap()).one(b"early");
        early.opened_number(7);
        assert_eq!(count(&inputs), 2, "the open's place went to its channel");
        drop(failed);
        assert_eq!(count(&inputs), 1, "the failed open gave its place back");
        assert!(inputs.get(8).is_none(), "no place held for it");
        assert_eq!(count(&inputs), 1);
        drop(input);
        inputs.close(7);
        assert_eq!(count(&inputs), 0);
    }

    /// A channel the client closes as soon as it confirms Warpgate's open,
    /// before the open is handed its channel (a forwarded connection the
    /// client could not pass on), gives its place back: closing such
    /// channels again and again never fills the connection.
    #[test]
    fn a_channel_closed_before_its_open_resolves_gives_its_place_back() {
        let inputs = ChannelInputs::default();
        let count = |inputs: &ChannelInputs| inputs.channels().count.load(Ordering::SeqCst);
        let max = u32::try_from(MAX_CHANNELS_PER_CONNECTION).unwrap();
        for channel in 0..max {
            let place = inputs.reserve().expect("a place for the open");
            // The client confirmed the open and closed the channel; the close
            // is handled before the open's task hands the place over.
            inputs.close(channel);
            place.opened_number(channel);
        }
        assert_eq!(count(&inputs), 0, "no closed channel still counted");
        assert!(target_open(&inputs, max), "the next open is accepted");
        assert_eq!(count(&inputs), 1);
    }

    /// A channel closed before its open resolves, with input it sent before
    /// the close still queued for the target, keeps its place until that
    /// input is gone: such channels stop new opens at the cap, as closed
    /// channels with queued input do in the usual order.
    #[test]
    fn a_channel_closed_before_its_open_resolves_counts_while_its_input_is_queued() {
        let inputs = ChannelInputs::default();
        let count = |inputs: &ChannelInputs| inputs.channels().count.load(Ordering::SeqCst);

        let place = inputs.reserve().expect("a place for the open");
        let held = Fixture::of(inputs.get(0).unwrap()).one(b"queued");
        inputs.close(0);
        place.opened_number(0);
        assert_eq!(count(&inputs), 1, "its input is still queued");
        drop(held);
        assert_eq!(count(&inputs), 0, "its input is gone");

        let max = u32::try_from(MAX_CHANNELS_PER_CONNECTION).unwrap();
        let mut queued = Vec::new();
        for channel in 0..max {
            let place = inputs.reserve().expect("a place for the open");
            queued.push(Fixture::of(inputs.get(channel).unwrap()).one(b"queued"));
            inputs.close(channel);
            place.opened_number(channel);
        }
        assert_eq!(count(&inputs), MAX_CHANNELS_PER_CONNECTION);
        assert!(inputs.reserve().is_none(), "past the cap");
        assert!(!target_open(&inputs, max), "past the cap");
        queued.clear();
        assert_eq!(count(&inputs), 0, "all their input is gone");
    }

    /// One channel open Warpgate asked for, whose answer the test gives.
    struct TestOpen {
        answer: Option<oneshot::Sender<Result<ChannelId, russh::Error>>>,
        seen: tokio::task::JoinHandle<Result<ChannelId, russh::Error>>,
    }

    impl TestOpen {
        /// Asks for an open; the session gives up on it after `timeout`.
        fn start(inputs: &ChannelInputs, timeout: std::time::Duration) -> Self {
            let place = inputs.reserve().unwrap();
            let (answer, client) = oneshot::channel();
            let open = async move { client.await.unwrap_or(Err(russh::Error::Disconnect)) };
            let seen = tokio::spawn(server_open_answer(place, open, |id| *id, timeout));
            Self {
                answer: Some(answer),
                seen,
            }
        }

        /// The client answers.
        async fn answer(&mut self, answer: Result<ChannelId, russh::Error>) {
            if let Some(sender) = self.answer.take() {
                let _ = sender.send(answer);
            }
            // Let whatever waits on the answer take it.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// A place belongs to one open, whatever order the channel's first
    /// input, the client's answer and the session's timeout come in: the
    /// connection counts exactly the channels it holds, and no more than
    /// [`MAX_CHANNELS_PER_CONNECTION`].
    #[tokio::test]
    async fn each_open_uses_its_own_place_whatever_the_order() {
        use std::time::Duration;
        let inputs = ChannelInputs::default();
        let count = |inputs: &ChannelInputs| inputs.channels().count.load(Ordering::SeqCst);
        let mut held = Vec::new();
        let mut input = |channel: u32| -> bool {
            inputs
                .get(channel)
                .map(|window| held.push(Fixture::of(window).one(b"x")))
                .is_some()
        };

        // A: confirmed (its first input arrives) as the session times out,
        // while B is still waiting.
        let mut a = TestOpen::start(&inputs, Duration::ZERO);
        let mut b = TestOpen::start(&inputs, Duration::from_secs(60));
        assert!(input(10), "A's first input");
        assert!(a.seen.await.unwrap().is_err(), "the session gave A up");
        a.seen = tokio::spawn(async { Err(russh::Error::Disconnect) });
        a.answer(Ok(channel_id(10))).await;
        b.answer(Ok(channel_id(11))).await;
        assert!(b.seen.await.unwrap().is_ok());
        assert_eq!(count(&inputs), 2, "A and B both counted");
        assert!(input(11), "B's input is taken");

        // C: times out first, then the client confirms, then input.
        let mut c = TestOpen::start(&inputs, Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.answer(Ok(channel_id(12))).await;
        assert!(input(12), "C's input is counted");
        assert_eq!(count(&inputs), 3, "A, B and C");

        // D: times out, then the client refuses it: its place comes back.
        let mut d = TestOpen::start(&inputs, Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(50)).await;
        d.answer(Err(russh::Error::Disconnect)).await;
        assert_eq!(count(&inputs), 3, "D gave its place back");

        // The connection holds three channels: exactly MAX - 3 more fit.
        let more: Vec<_> = std::iter::from_fn(|| inputs.reserve())
            .take(MAX_CHANNELS_PER_CONNECTION)
            .collect();
        assert_eq!(more.len(), MAX_CHANNELS_PER_CONNECTION - 3);
        drop(more);
        assert_eq!(count(&inputs), 3);
        drop(held);
    }
}
