use std::collections::{HashMap, VecDeque};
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
use crate::connection_memory::{
    ChannelPlace, ConnectionMemory, REQUESTS_PAID_BY_OPEN, SMALLEST_PACKET,
};
use crate::input_budget::{RequestBudgets, RequestCharge, Share};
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
    /// A copy of terminal input that is about to be merged while the target is
    /// not connected yet: the session may be waiting for it (Ctrl-C, the
    /// answer to a question). The reply says whether the session took it, and
    /// it is not for the target.
    TerminalInput(ServerChannelId, Bytes, oneshot::Sender<bool>),
    /// Data that was merged. Unlike [`Self::Data`] it is only for the target:
    /// what the session may wait for came as [`Self::TerminalInput`].
    MergedData(ServerChannelId, Bytes, oneshot::Sender<()>),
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
    /// Follows every request on a channel, with what the request takes of the
    /// channel's and the connection's limits: passed on behind the request,
    /// and dropped once the request has reached the target (or is dropped).
    RequestCharge(ServerChannelId, RequestCharge),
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
            | Self::TerminalInput(channel, ..)
            | Self::MergedData(channel, ..)
            | Self::ExtendedData(channel, ..)
            | Self::ChannelClose(channel, ..)
            | Self::ChannelInputRefused(channel, ..)
            | Self::ChannelEof(channel, ..)
            | Self::WindowChangeRequest(channel, ..)
            | Self::Signal(channel, ..)
            | Self::ExecRequest(channel, ..)
            | Self::EnvRequest(channel, ..)
            | Self::X11Request(channel, ..)
            | Self::AgentForward(channel, ..)
            | Self::RequestCharge(channel, ..) => Some(*channel),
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

/// The input window every channel starts with, and never has less than: how
/// much input the client may send on a channel before Warpgate gives any of
/// it back. Warpgate gives window back only once the target side has taken the
/// input (written it to the target, or dropped it), so a channel whose target
/// is slow or not reading holds at most its window, and its client waits on
/// it, as SSH intends. The connection's reader never stops for it, so the
/// connection's other channels, and a disconnect, are always seen.
pub const INITIAL_WINDOW: u32 = 64 * 1024;

/// The most a channel's window grows to (OpenSSH's default channel window).
/// It grows, at most doubling at a time, as the target takes input, and only
/// by what the channel gets of [`CONNECTION_WINDOW_POOL`].
pub const CHANNEL_WINDOW: u32 = 2 * 1024 * 1024;

/// What the windows of one connection's channels may add up to beyond their
/// [`INITIAL_WINDOW`]s. What counts is the window granted, not the input
/// held: SSH has no way to take a granted window back, so the client may send
/// all of it at any time. A channel whose target takes its input gives part of
/// its share up when little is left for others ([`Share::yield_back`]); all
/// of it goes back once the channel is closed and its queued input is gone.
pub const CONNECTION_WINDOW_POOL: usize = 16 * 1024 * 1024;

/// What every queued input message or request costs on top of its bytes, for
/// the memory that queueing it takes.
pub const QUEUED_MESSAGE_COST: usize = 512;

/// Once this many input messages wait on one channel (a full window of
/// full-sized ones), the input that follows is merged into pieces of
/// [`MERGED_PIECE`], each passed on as one message when one of those waiting
/// is taken. So many small writes cost about what their bytes do, and a client
/// that keeps within its window is not refused for sending them.
pub const MAX_QUEUED_MESSAGES: usize = 64;

/// The size merged input is collected to.
const MERGED_PIECE: usize = 32 * 1024;

/// The room a merged piece grows by: the most it holds unused.
const MERGED_PIECE_STEP: usize = 4 * 1024;

/// What a request costs on top of its size: a message for itself, and one for
/// the merged input it may send on ahead of it before the piece is full.
const REQUEST_COST: usize = 2 * QUEUED_MESSAGE_COST;

/// The most the requests waiting on one channel for its target (one that is
/// still connecting, waiting for approval, or not taking input) may cost, each
/// its size plus [`REQUEST_COST`]. Requests past it are refused. Merged input
/// that switches between plain and extended data is counted here too, a
/// message for each switch; past the limit, or the connection's or the user's,
/// the channel is closed.
pub const REQUEST_QUEUE_LIMIT: usize = 512 * 1024;

/// The same, for all of the connection's channels together.
pub const CONNECTION_REQUEST_LIMIT: usize = 2 * 1024 * 1024;

/// The most channels one connection may hold. A channel counts from its open
/// (for one Warpgate opens towards the client, from when it asks the client to
/// open it) until it is closed and the last of its queued input is gone, so
/// closing a channel whose input the target has not taken yet frees nothing.
pub const MAX_CHANNELS_PER_CONNECTION: usize = 128;

/// The longest host name a client may name, for either end of a forwarded
/// connection: the longest DNS name.
const MAX_HOST_NAME: usize = 255;

/// The longest socket path a client may ask to be connected to.
const MAX_SOCKET_PATH: usize = 4096;

/// The longest terminal type a client may name.
const MAX_TERM: usize = 256;

/// The longest login name, which holds a user's and a target's. Every attempt
/// logs it, and the log waits for the database without a limit of its own.
const MAX_LOGIN_NAME: usize = 1024;

fn login_name(name: &str) -> Option<Secret<String>> {
    if name.len() > MAX_LOGIN_NAME {
        debug!(bytes = name.len(), "Refusing a login name that is too long");
        return None;
    }
    Some(Secret::new(name.to_owned()))
}

/// What a channel to a host or a socket keeps of its names: the request to the
/// target, and three times what its recording needs.
const CHANNEL_NAMES_COST: usize = 4 * MAX_SOCKET_PATH;

const _: () = assert!(4 * MAX_HOST_NAME <= CHANNEL_NAMES_COST);

/// The most the input and requests waiting for one connection's targets can
/// take, whatever the client sends: 33 MiB, as the sum below.
/// russh's own buffers are not in it: a packet at a time, or what arrives
/// during a key exchange, which russh bounds by the windows open then.
pub const CONNECTION_INPUT_LIMIT: usize = 34 * 1024 * 1024;

/// All the window the connection's channels can have at once: 8 + 16 MiB.
const ALL_WINDOWS: usize =
    MAX_CHANNELS_PER_CONNECTION * INITIAL_WINDOW as usize + CONNECTION_WINDOW_POOL;

/// The worst case, each part at its own limit:
///
/// - the bytes: every window sent in full (24 MiB);
/// - a message for each full merged piece (0.375 MiB);
/// - on every channel, [`MAX_QUEUED_MESSAGES`] messages, one piece still being
///   merged, and one sent on by the client's EOF before it was full
///   (4.125 MiB);
/// - the unused room of the piece each channel is merging (0.5 MiB);
/// - the names every channel was opened with (2 MiB);
/// - the requests (2 MiB), which pay for whatever else they send on.
const WORST_CASE: usize = ALL_WINDOWS
    + ALL_WINDOWS / MERGED_PIECE * QUEUED_MESSAGE_COST
    + MAX_CHANNELS_PER_CONNECTION * (MAX_QUEUED_MESSAGES + 2) * QUEUED_MESSAGE_COST
    + MAX_CHANNELS_PER_CONNECTION * MERGED_PIECE_STEP
    + MAX_CHANNELS_PER_CONNECTION * CHANNEL_NAMES_COST
    + CONNECTION_REQUEST_LIMIT;

const _: () = assert!(WORST_CASE <= CONNECTION_INPUT_LIMIT);

/// What a channel's input can take whatever is free of the user's budget, and
/// so what its open pays for: its first window, the messages it comes in, the
/// unused room of the piece being merged, the names it was opened with, and its
/// first requests.
pub const CHANNEL_INPUT_COST: usize = INITIAL_WINDOW as usize
    + (INITIAL_WINDOW as usize / MERGED_PIECE + MAX_QUEUED_MESSAGES + 2) * QUEUED_MESSAGE_COST
    + MERGED_PIECE_STEP
    + CHANNEL_NAMES_COST
    + REQUESTS_PAID_BY_OPEN;

/// Why a channel's input was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// The client sent more than the window it was granted.
    OverWindow,
    /// The client switched between plain and extended data more often than
    /// [`REQUEST_QUEUE_LIMIT`] allows while its input waited.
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
                None => ServerHandlerEvent::MergedData(channel, data, reply),
                Some(code) => ServerHandlerEvent::ExtendedData(channel, data, code, reply),
            };
            events.send(event).err().map(|error| error.0)
        }),
    }
}

/// One of the connection's places for a channel, given back when dropped.
struct ChannelSlot {
    count: Arc<AtomicUsize>,
    /// What the channel takes of the user's budget.
    _place: ChannelPlace,
}

impl ChannelSlot {
    fn new(count: &Arc<AtomicUsize>, place: ChannelPlace) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self {
            count: count.clone(),
            _place: place,
        }
    }
}

impl Drop for ChannelSlot {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Input to pass on to the session as one message: plain data, or extended
/// data with its code.
type Message = (Option<u32>, Bytes);

/// A piece of the input merged while a channel had [`MAX_QUEUED_MESSAGES`]
/// waiting.
struct Staged {
    /// Extended data's code; `None` for plain data.
    ext: Option<u32>,
    /// At most [`MERGED_PIECE`].
    data: Vec<u8>,
    /// Pays for the message, if it was started by a switch between plain and
    /// extended data rather than because the piece before it was full.
    charge: Option<RequestCharge>,
}

impl Staged {
    /// Adds the start of `data`, as far as it fits, and returns the rest.
    fn fill<'a>(&mut self, data: &'a [u8]) -> &'a [u8] {
        let room = MERGED_PIECE.saturating_sub(self.data.len());
        let (now, rest) = data.split_at(room.min(data.len()));
        if self.data.capacity() - self.data.len() < now.len() {
            self.data
                .reserve_exact(now.len().max(MERGED_PIECE_STEP).min(room));
        }
        self.data.extend_from_slice(now);
        rest
    }
}

/// One channel's window and queue accounting. The channel's window is
/// [`INITIAL_WINDOW`] and its share of the connection's pool; until the
/// channel closes, that is always `remaining`, `to_return` and `queued_bytes`
/// together.
struct WindowState {
    /// Bytes the client may still send: the window granted at open, less what
    /// it has sent, plus what has been given back since.
    remaining: u64,
    /// Bytes the target has taken that are not yet given back.
    to_return: u32,
    /// The input queued for the target and not yet taken, merged input
    /// included.
    queued_bytes: usize,
    /// Input messages queued for the target and not yet taken.
    queued_messages: usize,
    /// Input that arrived while [`MAX_QUEUED_MESSAGES`] were waiting. Never
    /// any unless that many still are: each one taken sends a piece on.
    staged: VecDeque<Staged>,
    /// The channel's part of [`CONNECTION_WINDOW_POOL`].
    share: Share,
    /// What the channel's waiting requests are counted against.
    requests: RequestBudgets,
    /// The channel has a terminal.
    terminal: bool,
    /// An exec, shell or subsystem request was taken: one per channel.
    started: bool,
    /// The client sent its EOF: one per channel.
    eof: bool,
    /// A refused request has been logged: one line per channel is enough.
    refusal_logged: bool,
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
    fn new(memory: &ConnectionMemory, slot: Option<ChannelSlot>) -> Self {
        Self {
            remaining: u64::from(INITIAL_WINDOW),
            to_return: 0,
            queued_bytes: 0,
            queued_messages: 0,
            staged: VecDeque::new(),
            share: memory.windows.share(),
            requests: RequestBudgets::new(
                REQUEST_QUEUE_LIMIT,
                memory.requests.clone(),
                memory.user_windows(),
                REQUESTS_PAID_BY_OPEN,
            ),
            terminal: false,
            started: false,
            eof: false,
            refusal_logged: false,
            closed: false,
            retired: false,
            sink: None,
            slot,
        }
    }

    /// Counts `data` arriving (extended data when `ext` is set). Returns what
    /// to pass on now, which is nothing when it was merged; refused when the
    /// client sent more than it was granted, or switched streams too often.
    fn receive(
        &mut self,
        data: &[u8],
        ext: Option<u32>,
        window: &SharedWindow,
    ) -> Result<Option<Message>, Refused> {
        let bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if bytes > self.remaining {
            return Err(Refused::OverWindow);
        }
        let merge = self.merges();
        if merge {
            self.stage(data, ext)?;
        }
        self.remaining -= bytes;
        self.queued_bytes += data.len();
        Ok((!merge).then(|| self.message(ext, data.to_vec(), None, window)))
    }

    /// Whether input that arrives now is merged.
    fn merges(&self) -> bool {
        !self.staged.is_empty() || self.queued_messages >= MAX_QUEUED_MESSAGES
    }

    /// Merges `data` behind the input already waiting. Changes nothing when it
    /// is refused.
    fn stage(&mut self, data: &[u8], ext: Option<u32>) -> Result<(), Refused> {
        let mut charge = None;
        let mut rest = data;
        if let Some(last) = self.staged.back_mut() {
            if last.ext == ext {
                rest = last.fill(data);
            } else {
                charge = Some(
                    self.requests
                        .charge(QUEUED_MESSAGE_COST)
                        .ok_or(Refused::QueueFull)?,
                );
                last.data.shrink_to_fit();
            }
        }
        for piece in rest.chunks(MERGED_PIECE) {
            self.staged.push_back(Staged {
                ext,
                data: piece.to_vec(),
                charge: charge.take(),
            });
        }
        Ok(())
    }

    /// A queued message of `data`, whose bytes are already counted.
    fn message(
        &mut self,
        ext: Option<u32>,
        data: Vec<u8>,
        charge: Option<RequestCharge>,
        window: &SharedWindow,
    ) -> Message {
        self.queued_messages += 1;
        let input = QueuedInput {
            data,
            window: window.clone(),
            _charge: charge,
        };
        (ext, Bytes::from_owner(input))
    }

    /// The first piece of the merged input, as one message, if there is any.
    fn unstage(&mut self, window: &SharedWindow) -> Option<Message> {
        let mut staged = self.staged.pop_front()?;
        if self.staged.is_empty() {
            self.staged = VecDeque::new();
        }
        staged.data.shrink_to_fit();
        Some(self.message(staged.ext, staged.data, staged.charge, window))
    }

    /// The channel's window: what its client may send, has sent and is still
    /// queued, or is about to get back.
    const fn window(&self) -> usize {
        INITIAL_WINDOW as usize + self.share.amount()
    }

    /// `len` bytes of queued input were taken by the target (or dropped).
    /// Returns how much window to give back now, if any.
    ///
    /// Window is given back once half of the channel's has collected, rather
    /// than for every packet. A client that has used up its window always gets
    /// some back: once the target has taken all it sent, the whole window has
    /// collected, and less than half of it is ever held back.
    fn taken(&mut self, len: usize) -> Option<u32> {
        self.queued_bytes = self.queued_bytes.saturating_sub(len);
        self.queued_messages = self.queued_messages.saturating_sub(1);
        self.trim_share();
        self.to_return = self
            .to_return
            .saturating_add(u32::try_from(len).unwrap_or(u32::MAX));
        if self.retired || (self.to_return as usize) < self.window() / 2 {
            return None;
        }
        let mut amount = std::mem::take(&mut self.to_return);
        if !self.closed {
            amount = self.resize(amount);
        }
        self.remaining = self.remaining.saturating_add(u64::from(amount));
        Some(amount)
    }

    /// Grows or shrinks the channel's window by adding to, or holding back
    /// from, the `amount` about to be given back. At most half of the
    /// channel's share is held back, so never all of `amount`.
    fn resize(&mut self, amount: u32) -> u32 {
        let window = self.window();
        let more = self
            .share
            .grow(window.min((CHANNEL_WINDOW as usize).saturating_sub(window)));
        let less = self.share.yield_back(amount as usize);
        // Both are at most `CHANNEL_WINDOW`.
        amount
            .saturating_add(u32::try_from(more).unwrap_or(0))
            .saturating_sub(u32::try_from(less).unwrap_or(0))
    }

    /// Once closed, no more input is taken in, so only what is still queued
    /// needs a share.
    fn trim_share(&mut self) {
        if self.closed {
            self.share
                .shrink_to(self.queued_bytes.saturating_sub(INITIAL_WINDOW as usize));
        }
    }

    /// Passes a piece of the merged input on, once fewer than
    /// [`MAX_QUEUED_MESSAGES`] wait. Done under the channel's lock, so nothing
    /// the handler passes on can overtake it. Returns the event if the session
    /// is gone, to be dropped once the lock is released. The input merged
    /// behind it is dropped here: each piece passed on from the drop of the
    /// one before would go one call deeper.
    fn flush(&mut self, window: &SharedWindow) -> Option<ServerHandlerEvent> {
        if self.closed || self.queued_messages >= MAX_QUEUED_MESSAGES {
            return None;
        }
        let forward = self.sink.as_ref()?.forward.clone();
        let (ext, data) = self.unstage(window)?;
        let undelivered = forward(ext, data);
        if undelivered.is_some() {
            self.close();
        }
        undelivered
    }

    /// A request costing `size` bytes arrives: what it takes until it has
    /// reached the target, or `None` when it is refused because those already
    /// waiting, on the channel or on the connection, cost too much.
    fn request(&self, size: usize) -> Option<RequestCharge> {
        self.requests.charge(size.saturating_add(REQUEST_COST))
    }

    /// The target closed the channel: merged input is dropped, and input is
    /// no longer passed on. Window still comes back for what was queued, so a
    /// client in the middle of a write is not left waiting on it.
    fn close(&mut self) {
        self.closed = true;
        for staged in std::mem::take(&mut self.staged) {
            self.queued_bytes = self.queued_bytes.saturating_sub(staged.data.len());
        }
        self.trim_share();
    }

    /// The channel is gone: as [`Self::close`], and nothing more is given back.
    fn retire(&mut self) {
        self.retired = true;
        self.close();
    }

    /// What the channel's queued input takes, with the unused room of its
    /// merged pieces. Messages paid for by a request are counted again here.
    #[cfg(test)]
    fn queued_cost(&self) -> usize {
        let unused: usize = self
            .staged
            .iter()
            .map(|staged| staged.data.capacity() - staged.data.len())
            .sum();
        let messages = self.queued_messages + self.staged.len();
        self.queued_bytes + unused + messages * QUEUED_MESSAGE_COST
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
    /// See [`Staged::charge`].
    _charge: Option<RequestCharge>,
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
    /// What the connection's channels share, and take of the user's budget.
    memory: Arc<ConnectionMemory>,
    /// Channels with a lower number have no entry in `gone` any more, if they
    /// had one; none is made for them.
    forgotten: u32,
    /// The target is connected: the session waits for no terminal input.
    target_connected: bool,
}

impl Channels {
    /// A place for another channel: `None`, saying so in the log, when the
    /// connection or the user has none left.
    fn slot(&self) -> Option<ChannelSlot> {
        if self.is_full() {
            warn!("Refusing a channel open: the connection has too many channels");
            return None;
        }
        // Logs a refusal itself, once for all of the user's channels.
        let place = self.memory.input_place()?;
        Some(ChannelSlot::new(&self.count, place))
    }

    fn window_in(&self, slot: Option<ChannelSlot>) -> SharedWindow {
        Arc::new(Mutex::new(WindowState::new(&self.memory, slot)))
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
/// channel's target closing, updates it through [`Self::target_closed`]. The
/// map lives as long as the connection's handler and session, so whatever
/// entries remain are freed with them.
#[derive(Clone, Default)]
pub struct ChannelInputs(Arc<Mutex<Channels>>);

impl ChannelInputs {
    fn channels(&self) -> std::sync::MutexGuard<'_, Channels> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the connection's channels share, for the target side too.
    pub fn memory(&self) -> Arc<ConnectionMemory> {
        self.channels().memory.clone()
    }

    /// The channel's input state; `None` once the target has closed it. A
    /// channel with no entry yet is one Warpgate opened towards the client
    /// (remote forwarding, X11, agent forwarding) whose first input came in
    /// before [`ServerOpenPlace::opened`]: it starts with the window any
    /// channel does, as russh granted it, and its open's place, still held,
    /// counts for it until the open hands it over. With no open
    /// waiting, it is `None`.
    fn get(&self, channel: u32) -> Option<SharedWindow> {
        let mut channels = self.channels();
        if let Some(window) = channels.open.get(&channel) {
            return Some(window.clone());
        }
        if channels.gone.contains_key(&channel) {
            return None;
        }
        if channels.waiting == 0 || channel < channels.forgotten {
            return None;
        }
        let window = channels.window_in(None);
        channels.open.insert(channel, window.clone());
        Some(window)
    }

    /// What the connection's queued input and waiting requests take now.
    /// Counts the entries of open channels only, and messages that a request
    /// pays for twice.
    #[cfg(test)]
    pub fn held(&self) -> usize {
        let channels = self.channels();
        let input: usize = channels.open.values().map(|w| lock(w).queued_cost()).sum();
        input + channels.memory.requests.used()
    }

    /// The connection's window pool and request limit.
    #[cfg(test)]
    pub fn budgets(
        &self,
    ) -> (
        Arc<crate::input_budget::Budget>,
        Arc<crate::input_budget::Budget>,
    ) {
        let channels = self.channels();
        (
            channels.memory.windows.clone(),
            channels.memory.requests.clone(),
        )
    }

    /// An open channel's window, what its client may still send of it, and
    /// what is waiting to be given back.
    #[cfg(test)]
    pub fn window(&self, channel: u32) -> (usize, usize, usize) {
        let channels = self.channels();
        let state = lock(&channels.open[&channel]);
        let remaining = usize::try_from(state.remaining).unwrap();
        (state.window(), remaining, state.to_return as usize)
    }

    /// Whether the connection has no place left for another channel.
    #[cfg(test)]
    pub fn is_full(&self) -> bool {
        self.channels().is_full()
    }

    /// Holds a place for a channel Warpgate is about to ask the client to
    /// open: `None` when the connection or its user has none left. The place counts from
    /// now, so channels whose opens are still on their way count too.
    pub fn reserve(&self) -> Option<ServerOpenPlace> {
        let mut channels = self.channels();
        let slot = channels.slot()?;
        channels.waiting += 1;
        Some(ServerOpenPlace {
            inputs: self.clone(),
            slot: Some(slot),
        })
    }

    /// The target closed the channel (or its input was refused): the input
    /// still queued and arriving for it is dropped, and its place is given
    /// back once the queued input is gone, without waiting for the client's
    /// close. This never creates an entry: the client's close may already have
    /// removed it, and one made now would outlive the channel.
    pub fn target_closed(&self, channel: u32) {
        let mut channels = self.channels();
        if let Some(window) = channels.open.remove(&channel) {
            // russh reports no close from the client after Warpgate's own, so
            // an entry goes once its input is gone and so many channels came
            // after it that russh holds it no longer.
            let recent = channel.saturating_sub(2 * super::MAX_CHANNELS);
            channels.forgotten = channels.forgotten.max(recent);
            channels
                .gone
                .retain(|number, window| *number >= recent || window.strong_count() > 0);
            lock(&window).close();
            channels.gone.insert(channel, Arc::downgrade(&window));
        }
    }

    /// The target is connected: what is typed is for it alone from now on.
    pub fn target_connected(&self) {
        self.channels().target_connected = true;
    }

    /// Whether the session must see `data` now, though it would be merged.
    fn is_for_session(&self, window: &SharedWindow, data: &[u8], ext: Option<u32>) -> bool {
        if ext.is_some() || data.is_empty() || self.channels().target_connected {
            return false;
        }
        let state = lock(window);
        state.terminal
            && !state.closed
            && state.merges()
            && u64::try_from(data.len()).is_ok_and(|len| len <= state.remaining)
    }

    /// As [`Self::opened_channel`], for a test that has no russh channel id.
    #[cfg(test)]
    pub fn opened(&self, channel: u32) -> bool {
        self.open(channel)
    }

    /// A channel with this number was just opened by the client: `false`
    /// when the connection or its user has no place left for it. Otherwise replaces any
    /// state left by an earlier channel of the same number, so the new one
    /// starts with a fresh window, and input still queued for the old one
    /// gives nothing back to the new one.
    pub fn opened_channel(&self, channel: ChannelId) -> bool {
        self.open(u32::from(channel))
    }

    fn open(&self, channel: u32) -> bool {
        let mut channels = self.channels();
        let Some(slot) = channels.slot() else {
            return false;
        };
        channels.remove(channel);
        let window = channels.window_in(Some(slot));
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
            (None, None) if channel < channels.forgotten => None,
            (None, None) => Some(None),
        };
        // `None`: a dead or forgotten gone entry, which had a place of its own.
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
        let window = channels.window_in(Some(slot));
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
    /// Pass this on (`None` when the input was merged): the bytes give their
    /// window back once dropped.
    Input(Option<Message>),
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
        Ok(message) => Received::Input(message),
        Err(refused) => Received::Refused(refused),
    }
}

/// Counts input the session took for itself, `len` bytes of it within the
/// window, as arrived and taken.
fn input_was_taken(window: &SharedWindow, len: usize, sink: impl FnOnce() -> Sink) {
    let mut state = lock(window);
    state.remaining = state
        .remaining
        .saturating_sub(u64::try_from(len).unwrap_or(u64::MAX));
    state.queued_bytes += len;
    state.queued_messages += 1;
    let amount = state.taken(len);
    let grant = state.sink.get_or_insert_with(sink).grant.clone();
    drop(state);
    if let Some(amount) = amount {
        grant(amount);
    }
}

/// The input merged on a channel, to pass on, in order, before anything else
/// of the channel's.
fn unstage(window: Option<&SharedWindow>) -> Vec<Message> {
    let Some(window) = window else {
        return Vec::new();
    };
    let mut state = lock(window);
    if state.closed {
        return Vec::new();
    }
    std::iter::from_fn(|| state.unstage(window)).collect()
}

pub struct ServerHandler {
    pub event_tx: UnboundedSender<ServerHandlerEvent>,
    /// Optional custom banner shown to the client during authentication.
    pub banner: Option<String>,
    /// Per channel, the input window and queue (see [`INITIAL_WINDOW`]).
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
        let sink = || sink_through(handle, events, channel);
        let mut seen = false;
        if let Some(window) = &window
            && self.channel_inputs.is_for_session(window, data, ext)
        {
            let (tx, rx) = oneshot::channel();
            // A copy: the input itself stays where its bytes are counted.
            self.send_event(ServerHandlerEvent::TerminalInput(
                ServerChannelId(channel),
                Bytes::copy_from_slice(data),
                tx,
            ))?;
            if rx.await.unwrap_or(false) {
                input_was_taken(window, data.len(), sink);
                return Ok(());
            }
            seen = true;
        }
        match receive_input(window.as_ref(), data, ext, sink) {
            Received::Input(message) => {
                if let Some((ext, data)) = message {
                    self.pass_on(channel, ext, data, seen).await?;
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
    /// `for_target`: it was merged, or the session has seen it.
    async fn pass_on(
        &self,
        channel: ChannelId,
        ext: Option<u32>,
        data: Bytes,
        for_target: bool,
    ) -> Result<(), ServerHandlerError> {
        let channel = ServerChannelId(channel);
        let (tx, rx) = oneshot::channel();
        self.send_event(match ext {
            None if for_target => ServerHandlerEvent::MergedData(channel, data, tx),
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
        for (ext, data) in unstage(window.as_ref()) {
            self.pass_on(channel, ext, data, true).await?;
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

    /// Before a request on `channel` goes to the session: `None` when the
    /// request is refused, because the requests already waiting for the
    /// target cost too much with it (`size` bytes), or because it would start
    /// a second exec, shell or subsystem (`starts`) on the channel. Only once
    /// it is admitted is the input merged before it passed on: a refused
    /// request passes nothing on. The charge goes with the request
    /// ([`Self::send_request`]).
    async fn admit_request(
        &self,
        channel: ChannelId,
        kind: &'static str,
        size: usize,
        starts: bool,
    ) -> Result<Option<RequestCharge>, ServerHandlerError> {
        let Some(charge) = self.decide_request(channel, kind, size, starts) else {
            return Ok(None);
        };
        self.flush_input(channel).await?;
        Ok(Some(charge))
    }

    /// Whether a request on `channel` is admitted: see [`Self::admit_request`].
    fn decide_request(
        &self,
        channel: ChannelId,
        kind: &'static str,
        size: usize,
        starts: bool,
    ) -> Option<RequestCharge> {
        let window = self.channel_inputs.get(u32::from(channel))?;
        // Before the window is locked: this takes the lock of all channels.
        let memory = self.channel_inputs.memory();
        let mut window = lock(&window);
        if starts && window.started {
            debug!(
                channel = u32::from(channel),
                request = kind,
                "Refusing a second exec, shell or subsystem on one channel"
            );
            return None;
        }
        // An exec's command is kept twice: its recording begins with it.
        let copies = if kind == "exec" { 2 } else { 1 };
        let charge = window
            .request(size.saturating_mul(copies))
            .filter(|_| memory.room_for_request(size));
        let Some(charge) = charge else {
            if !std::mem::replace(&mut window.refusal_logged, true) {
                warn!(
                    channel = u32::from(channel),
                    request = kind,
                    "Refusing requests: those waiting for the target take too much memory"
                );
            }
            return None;
        };
        if starts {
            window.started = true;
        }
        Some(charge)
    }

    /// Passes an admitted request on, with its charge behind it.
    fn send_request(
        &self,
        channel: ChannelId,
        request: ServerHandlerEvent,
        charge: RequestCharge,
    ) -> Result<(), ServerHandlerError> {
        self.send_event(request)?;
        self.send_event(ServerHandlerEvent::RequestCharge(
            ServerChannelId(channel),
            charge,
        ))
    }

    /// A channel the client opens takes one of the connection's places, and
    /// room in the user's budget: `None` (the open refused) when none is left,
    /// or when it takes only packets below [`SMALLEST_PACKET`].
    async fn open_reply(
        &self,
        channel: &Channel<Msg>,
        reply: ChannelOpenHandle,
    ) -> Option<ChannelOpenHandleWrapper> {
        if channel.max_packet_size() < SMALLEST_PACKET {
            debug!("Refusing a channel: the client takes only tiny packets on it");
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return None;
        }
        let channel = channel.id();
        if !self.channel_inputs.opened_channel(channel) {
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
        let Some(reply) = self.open_reply(&channel, reply).await else {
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
        let Some(charge) = self
            .admit_request(channel, "subsystem", name.len(), true)
            .await?
        else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let name = name.to_string();
        let (tx, rx) = oneshot::channel();

        self.send_request(
            channel,
            ServerHandlerEvent::SubsystemRequest(ServerChannelId(channel), name, tx),
            charge,
        )?;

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
        if term.len() > MAX_TERM {
            debug!("Refusing a terminal: its type is too long");
            session.channel_failure(channel)?;
            return Ok(());
        }
        let size = term.len().saturating_add(size_of_val(modes));
        let Some(charge) = self.admit_request(channel, "pty", size, false).await? else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if let Some(window) = self.channel_inputs.get(u32::from(channel)) {
            lock(&window).terminal = true;
        }
        let term = term.to_string();
        let modes = modes
            .iter()
            .take_while(|x| (x.0 as u8) > 0 && (x.0 as u8) < 160)
            .map(Clone::clone)
            .collect();

        let (tx, rx) = oneshot::channel();

        self.send_request(
            channel,
            ServerHandlerEvent::PtyRequest(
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
            ),
            charge,
        )?;

        let _ = rx.await;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(charge) = self.admit_request(channel, "shell", 0, true).await? else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();

        self.send_request(
            channel,
            ServerHandlerEvent::ShellRequest(ServerChannelId(channel), tx),
            charge,
        )?;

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
        let Some(user) = login_name(user) else {
            return Ok(Auth::reject());
        };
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
        let Some(user) = login_name(user) else {
            return Ok(Auth::reject());
        };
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
        let Some(user) = login_name(user) else {
            return Ok(Auth::reject());
        };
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
        let Some(user) = login_name(user) else {
            return Ok(Auth::reject());
        };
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
        let Some(charge) = self
            .admit_request(channel, "window change", 16, false)
            .await?
        else {
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        self.send_request(
            channel,
            ServerHandlerEvent::WindowChangeRequest(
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
            ),
            charge,
        )?;
        let _ = rx.await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // A channel ends its input once; an EOF after that adds nothing.
        if let Some(window) = self.channel_inputs.get(u32::from(channel))
            && std::mem::replace(&mut lock(&window).eof, true)
        {
            return Ok(());
        }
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
        let Some(charge) = self.admit_request(channel, "signal", size, false).await? else {
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        self.send_request(
            channel,
            ServerHandlerEvent::Signal(ServerChannelId(channel), signal_name, tx),
            charge,
        )?;
        let _ = rx.await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(charge) = self
            .admit_request(channel, "exec", data.len(), true)
            .await?
        else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let data = Bytes::from(data.to_vec());
        let (tx, rx) = oneshot::channel();
        self.send_request(
            channel,
            ServerHandlerEvent::ExecRequest(ServerChannelId(channel), data, tx),
            charge,
        )?;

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
        let Some(charge) = self.admit_request(channel, "env", size, false).await? else {
            return Ok(());
        };
        let variable_name = variable_name.to_string();
        let variable_value = variable_value.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_request(
            channel,
            ServerHandlerEvent::EnvRequest(
                ServerChannelId(channel),
                variable_name,
                variable_value,
                tx,
            ),
            charge,
        )?;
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
        if host_to_connect.len() > MAX_HOST_NAME || originator_address.len() > MAX_HOST_NAME {
            debug!("Refusing a forwarded connection: a host name is too long");
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        }
        let host_to_connect = host_to_connect.to_string();
        let originator_address = originator_address.to_string();
        let Some(reply) = self.open_reply(&channel, reply).await else {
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
        if socket_path.len() > MAX_SOCKET_PATH {
            debug!("Refusing a forwarded connection: the socket path is too long");
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        }
        let socket_path = socket_path.to_string();
        let Some(reply) = self.open_reply(&channel, reply).await else {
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
        let Some(charge) = self.admit_request(channel, "x11", size, false).await? else {
            return Ok(());
        };
        let x11_auth_protocol = x11_auth_protocol.to_string();
        let x11_auth_cookie = x11_auth_cookie.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_request(
            channel,
            ServerHandlerEvent::X11Request(
                ServerChannelId(channel),
                X11Request {
                    single_conection,
                    x11_auth_protocol,
                    x11_auth_cookie,
                    x11_screen_number,
                },
                tx,
            ),
            charge,
        )?;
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
        let Some(charge) = self
            .admit_request(channel, "agent forwarding", 0, false)
            .await?
        else {
            return Ok(false);
        };
        let (tx, rx) = oneshot::channel();
        self.send_request(
            channel,
            ServerHandlerEvent::AgentForward(ServerChannelId(channel), tx),
            charge,
        )?;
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

    #[test]
    fn a_login_name_is_only_so_long() {
        assert!(login_name(&"n".repeat(MAX_LOGIN_NAME)).is_some());
        assert!(login_name(&"n".repeat(MAX_LOGIN_NAME + 1)).is_none());
    }

    /// What one channel's queue stays within in these tests.
    const CHANNEL_QUEUE_LIMIT: usize = 2 * CHANNEL_WINDOW as usize;
    const INITIAL: usize = INITIAL_WINDOW as usize;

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
        fn new() -> Self {
            let channels = Channels::default();
            let slot = channels.slot();
            Self::of(channels.window_in(slot))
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
                Received::Input(message) => message.into_iter().map(|(_, d)| d).collect(),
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

        /// The channel's window is `window`, all of it accounted for.
        fn check_window(&self, window: usize) {
            let state = self.state();
            let parts = usize::try_from(state.remaining).unwrap()
                + state.to_return as usize
                + state.queued_bytes;
            assert_eq!((state.window(), parts), (window, window));
        }

        /// Sends what the client may, up to `most` bytes, in full-sized
        /// messages.
        fn send(&self, most: usize) -> Vec<Bytes> {
            let len = most.min(usize::try_from(self.state().remaining).unwrap());
            vec![0; len]
                .chunks(32 * 1024)
                .flat_map(|piece| self.pass(piece))
                .collect()
        }

        /// A target that takes all it is sent, for `rounds` windows' worth.
        fn stream(&self, rounds: usize) {
            for _ in 0..rounds {
                let sent = self.send(usize::MAX);
                assert!(!sent.is_empty(), "the client is stuck with no window");
                drop(sent);
            }
        }

        fn state(&self) -> std::sync::MutexGuard<'_, WindowState> {
            lock(&self.window)
        }
    }

    /// Window comes back only once the input is dropped (taken by the
    /// target), and in batches of half the window; the window doubles when
    /// there is room.
    #[test]
    fn window_is_given_back_once_the_input_is_taken() {
        let f = Fixture::new();
        let half = vec![0; INITIAL / 2];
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
        assert_eq!(
            *f.grants.lock().unwrap(),
            [INITIAL_WINDOW / 2 + INITIAL_WINDOW]
        );
        drop(second);
        assert_eq!(
            f.grants.lock().unwrap().len(),
            1,
            "half of the doubled window has not collected yet"
        );
        f.check_window(2 * INITIAL);
    }

    /// Empty data, data for a channel that is gone, and data for a channel
    /// the target closed are dropped without using any window or queue.
    #[test]
    fn empty_input_and_input_for_a_closed_channel_are_dropped() {
        let f = Fixture::new();
        assert!(matches!(f.receive(b""), Received::Dropped));
        assert_eq!(f.state().queued_cost(), 0);
        f.state().retire();
        assert!(matches!(f.receive(b"data"), Received::Dropped));
        assert_eq!(f.state().remaining, u64::from(INITIAL_WINDOW));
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
        let f = Fixture::new();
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
            f.state().queued_cost()
                <= sent.len() + (MAX_QUEUED_MESSAGES + 1) * QUEUED_MESSAGE_COST + MERGED_PIECE_STEP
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
        assert_eq!(f.state().queued_cost(), 0);
        assert_eq!(f.state().queued_messages, 0);
    }

    /// Requests are charged by their size until they reach the target (or are
    /// dropped), against their channel's limit and the connection's.
    #[test]
    fn requests_are_charged_by_size_while_they_wait() {
        let inputs = ChannelInputs::default();
        let half = REQUEST_QUEUE_LIMIT / 2 - REQUEST_COST;
        let mut waiting = Vec::new();
        let full = u32::try_from(CONNECTION_REQUEST_LIMIT / REQUEST_QUEUE_LIMIT).unwrap();
        for channel in 0..full {
            assert!(inputs.opened(channel));
            let f = Fixture::of(inputs.get(channel).unwrap());
            waiting.push(f.state().request(half).unwrap());
            waiting.push(f.state().request(half).unwrap());
            assert!(f.state().request(0).is_none(), "past the channel's limit");
        }
        assert!(inputs.opened(full));
        let last = Fixture::of(inputs.get(full).unwrap());
        assert!(
            last.state().request(0).is_none(),
            "past the connection's limit"
        );
        // Closing a channel frees nothing while its requests still wait.
        inputs.close(0);
        assert!(last.state().request(0).is_none());
        waiting.truncate(waiting.len() - 1);
        assert!(last.state().request(0).is_some(), "one reached the target");
        drop(waiting);
        assert_eq!(inputs.budgets().1.used(), 0);
    }

    /// A channel whose target keeps up gets the whole of [`CHANNEL_WINDOW`],
    /// and no more; every byte of window is accounted for on the way.
    #[test]
    fn a_window_grows_to_its_limit() {
        let f = Fixture::new();
        f.stream(20);
        f.check_window(CHANNEL_WINDOW as usize);
        let queued = f.send(usize::MAX);
        assert!(queued.len() <= MAX_QUEUED_MESSAGES + 1);
        f.check_window(CHANNEL_WINDOW as usize);
    }

    /// Channels that all send as much as they can never get more than the pool
    /// between them, end up with equal windows, and a channel that comes when
    /// they hold all they can still gets its part, at the others' expense.
    #[test]
    fn busy_channels_share_the_pool() {
        let inputs = ChannelInputs::default();
        let pool = inputs.budgets().0;
        let max = u32::try_from(MAX_CHANNELS_PER_CONNECTION).unwrap();
        let mut busy = Vec::new();
        for channel in 0..max {
            assert!(inputs.opened(channel));
            busy.push(Fixture::of(inputs.get(channel).unwrap()));
            for f in &busy {
                f.stream(1);
                assert!(pool.used() <= CONNECTION_WINDOW_POOL);
            }
        }
        // They send in a different order each time, as real ones would.
        for round in 0..50 {
            for turn in 0..busy.len() {
                busy[turn * (2 * round + 1) % busy.len()].stream(1);
            }
        }
        let part = CONNECTION_WINDOW_POOL / (MAX_CHANNELS_PER_CONNECTION + 1);
        for f in &busy {
            let window = f.state().window();
            f.check_window(window);
            let share = window - INITIAL;
            assert!(
                share > part * 9 / 10 && share < part * 11 / 10,
                "a share of {share}, not about {part}"
            );
        }
    }

    /// With nothing left in the pool a channel works on at its first window,
    /// whatever the size of what it sends, and grows once there is room.
    #[test]
    fn a_channel_never_stalls_without_the_pool() {
        let inputs = ChannelInputs::default();
        let pool = inputs.budgets().0;
        let all = pool.take(CONNECTION_WINDOW_POOL).unwrap();
        assert!(inputs.opened(1));
        let f = Fixture::of(inputs.get(1).unwrap());
        for size in [1, 100, 5_000, 32 * 1024] {
            for _ in 0..3 * INITIAL / size {
                assert!(!f.send(size).is_empty(), "stuck sending {size} bytes");
            }
            f.check_window(INITIAL);
        }
        drop(all);
        f.stream(20);
        f.check_window(CHANNEL_WINDOW as usize);
    }

    /// A channel's share of the pool goes back, once, however the channel
    /// ends: at once for what it has not sent, and as it is taken for what is
    /// queued.
    #[test]
    fn a_share_comes_back_however_the_channel_ends() {
        type End = fn(&ChannelInputs);
        let ends: [(&str, End); 5] = [
            ("the client closes", |i| i.close(1)),
            ("the target closes", |i| i.target_closed(1)),
            ("the target, then the client", |i| {
                i.target_closed(1);
                i.close(1);
            }),
            ("the number is reused", |i| assert!(i.opened(1))),
            ("the client disconnects", |i| {
                *i.channels() = Channels::default();
            }),
        ];
        for by_warpgate in [false, true] {
            for (end, finish) in ends {
                let inputs = ChannelInputs::default();
                let pool = inputs.budgets().0;
                if by_warpgate {
                    assert!(target_open(&inputs, 1));
                } else {
                    assert!(inputs.opened(1));
                }
                let f = Fixture::of(inputs.get(1).unwrap());
                f.stream(20);
                let share = CHANNEL_WINDOW as usize - INITIAL;
                assert_eq!(pool.used(), share);
                let mut queued = f.send(CHANNEL_WINDOW as usize / 2);
                drop(f);
                finish(&inputs);
                if end != "the client disconnects" {
                    let left = CHANNEL_WINDOW as usize / 2 - INITIAL;
                    assert_eq!(pool.used(), left, "{end}: only what is queued");
                    queued.truncate(queued.len() / 2);
                    assert!(pool.used() < left, "{end}: half of it was taken");
                }
                drop(queued);
                assert_eq!(pool.used(), 0, "{end}");
            }
        }
    }

    /// Input still queued for a closed channel gives nothing back, not even to
    /// a new channel that reuses its number.
    #[test]
    fn a_closed_or_reused_channel_gets_no_window_back() {
        let inputs = ChannelInputs::default();
        assert!(inputs.opened(1));
        let old_channel = Fixture::of(inputs.get(1).unwrap());
        let old = old_channel.one(&vec![0; INITIAL]);
        inputs.close(1);
        assert!(inputs.opened(1));
        let reused_channel = Fixture::of(inputs.get(1).unwrap());
        let reused = reused_channel.one(&vec![0; INITIAL]);
        drop(old);
        assert!(old_channel.grants.lock().unwrap().is_empty());
        drop(reused);
        assert_eq!(
            *reused_channel.grants.lock().unwrap(),
            [2 * INITIAL_WINDOW],
            "its own window, doubled"
        );

        // A reused number without a close in between (the client's close
        // raced the open) retires the old state as well.
        let first = Fixture::of(inputs.get(1).unwrap()).one(b"abc");
        assert!(inputs.opened(1));
        drop(first);
        assert_eq!(
            lock(&inputs.get(1).unwrap()).remaining,
            u64::from(INITIAL_WINDOW)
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
        let queued = f.one(&vec![0; INITIAL]);
        inputs.target_closed(1);
        drop(queued);
        assert_eq!(*f.grants.lock().unwrap(), [INITIAL_WINDOW]);

        assert!(inputs.opened(2));
        let g = Fixture::of(inputs.get(2).unwrap());
        let queued = g.one(&vec![0; INITIAL]);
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
        let f = Fixture::new();
        let mut queued: Vec<Bytes> = (0..MAX_QUEUED_MESSAGES)
            .flat_map(|_| f.pass(b"q"))
            .collect();
        let mut refused = false;
        for i in 0..20_000_u32 {
            let ext = (i % 2 == 1).then_some(1);
            match receive_input(Some(&f.window), b"x", ext, || f.sink()) {
                Received::Input(message) => queued.extend(message.map(|(_, d)| d)),
                Received::Refused(Refused::QueueFull) => {
                    refused = true;
                    break;
                }
                Received::Refused(other) => unreachable!("refused: {other:?}"),
                Received::Dropped => unreachable!("dropped"),
            }
            let cost = f.state().queued_cost();
            assert!(
                cost <= CHANNEL_QUEUE_LIMIT,
                "queued cost {cost} past the limit after {i} switches"
            );
        }
        assert!(refused, "the channel is refused once it reaches the limit");
        drop(queued);
    }

    /// Input merged in many pieces for a session that is gone is dropped
    /// without going one call deeper for each piece.
    #[test]
    fn merged_input_for_a_session_that_is_gone_is_dropped_flat() {
        fn gone() -> Sink {
            Sink {
                grant: Arc::new(|_| ()),
                forward: Arc::new(|ext, data| {
                    let (reply, _) = oneshot::channel();
                    let channel = ServerChannelId(channel_id(1));
                    Some(ServerHandlerEvent::ExtendedData(
                        channel,
                        data,
                        ext.unwrap_or_default(),
                        reply,
                    ))
                }),
            }
        }
        std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(|| {
                let inputs = ChannelInputs::default();
                assert!(inputs.opened(1));
                let window = inputs.get(1).unwrap();
                let mut queued = Vec::new();
                for i in 0..MAX_QUEUED_MESSAGES + 1_000 {
                    let ext = (i % 2 == 1).then_some(1);
                    match receive_input(Some(&window), b"x", ext, gone) {
                        Received::Input(message) => queued.extend(message),
                        _ => panic!("refused"),
                    }
                }
                assert_eq!(lock(&window).staged.len(), 1_000);
                drop(queued);
                assert_eq!(lock(&window).queued_cost(), 0);
                assert_eq!(inputs.budgets().1.used(), 0);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// What was needed for merged input goes once there is none, and what is
    /// known of channels the target closed does not add up.
    #[test]
    fn nothing_is_kept_of_what_is_over() {
        let f = Fixture::new();
        let mut queued = Vec::new();
        for i in 0..MAX_QUEUED_MESSAGES + 400 {
            let ext = (i % 2 == 1).then_some(1);
            match receive_input(Some(&f.window), b"x", ext, || f.sink()) {
                Received::Input(message) => queued.extend(message),
                _ => panic!("refused"),
            }
        }
        while let Some((_, data)) = queued.pop() {
            drop(data);
            queued.append(&mut f.forwarded.lock().unwrap());
        }
        assert_eq!(f.state().staged.capacity(), 0);

        let inputs = ChannelInputs::default();
        for channel in 0..5_000 {
            assert!(inputs.opened(channel));
            inputs.target_closed(channel);
            assert!(inputs.get(channel).is_none());
        }
        let known = inputs.channels().gone.len();
        assert!(known <= 1_000, "{known} closed channels are still known");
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
                    | ServerHandlerEvent::MergedData(_, data, reply)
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
        let mut waiting = Vec::new();
        while let Some(charge) = handler
            .admit_request(channel, "env", 1024, false)
            .await
            .unwrap()
        {
            waiting.push(charge);
        }
        for i in 0..20_000 {
            assert!(f.pass(b"x").is_empty(), "merged behind the queue");
            assert!(
                handler
                    .admit_request(channel, "env", 1024, false)
                    .await
                    .unwrap()
                    .is_none()
            );
            let cost = f.state().queued_cost();
            assert!(
                cost <= CHANNEL_QUEUE_LIMIT,
                "queued cost {cost} past the limit after {i} refused requests"
            );
        }
        assert!(held.lock().unwrap().is_empty(), "nothing passed on");
        drop(waiting);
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
