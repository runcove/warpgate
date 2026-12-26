//! What one user's SSH connections may make this node hold for them, input and
//! output together. It is counted per node: nothing is shared between nodes.
//!
//! [`USER_MEMORY_LIMIT`] is made up of:
//!
//! - what every connection, jump host and channel is sure to be able to take
//!   ([`CONNECTION_COST`], [`JUMP_HOST_COST`], [`CHANNEL_INPUT_COST`],
//!   [`CHANNEL_OUTPUT_COST`]), reserved
//!   before it is used: a channel open for which there is no room is refused;
//! - what channel windows grow to beyond their first, and waiting requests:
//!   at most [`USER_WINDOW_POOL`], so that however far windows have grown,
//!   there is room left for channels to open. A window that finds no room does
//!   not grow, and the channel goes on with its first window, which is its own;
//! - the screens that the commands of terminals are read from, and those that
//!   their recordings make snapshots of ([`ConnectionMemory::screen_share`]).
//!   Without room for one, the terminal goes on, and its commands are not
//!   detected, or its recording has no snapshots.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use tracing::{error, warn};
use uuid::Uuid;
use warpgate_common::UserId;

use crate::client::{
    CHANNEL_OUTPUT_COST, EVENT_QUEUE_CAPACITY, JUMP_HOST_WINDOW, MAX_EXIT_TEXT, MAX_FORWARD_NAME,
    MAX_WAITING_FORWARDS, OPENS_WAITING, OutputProgress,
};
use crate::input_budget::{Budget, Share};
use crate::server::target_menu::{MAX_MENU_COLS, MAX_MENU_ROWS};
use crate::server::{
    CHANNEL_INPUT_COST, CONNECTION_REQUEST_LIMIT, CONNECTION_WINDOW_POOL,
    MAX_CHANNELS_PER_CONNECTION, OUTBOUND_DATA_SLOTS, QUEUED_MESSAGE_COST, RUSSH_EVENT_BUFFER,
    SESSION_EVENT_QUEUE,
};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

/// The most this node holds for one user.
pub const USER_MEMORY_LIMIT: usize = 256 * MIB;

/// Of what a user has, one ticket's connections get this part at most, so that
/// whoever was given a ticket leaves room for its owner.
const TICKET_PART: usize = 4;

/// What of it is handed out. The rest pays for the messages that carry what
/// grown windows let in, [`QUEUED_MESSAGE_COST`] for every 32 KiB.
const USER_BUDGET: usize = 254 * MIB;

/// What the windows of all the user's channels may add up to beyond their
/// first ones, with the requests waiting for targets.
const USER_WINDOW_POOL: usize = 128 * MIB;

const _: () =
    assert!(USER_BUDGET + USER_WINDOW_POOL / (32 * KIB) * QUEUED_MESSAGE_COST <= USER_MEMORY_LIMIT);

/// What the output windows of one connection's channels may add up to beyond
/// their first ones.
const CONNECTION_OUTPUT_POOL: usize = 16 * MIB;

/// The requests a channel's open pays for, so that the first ones are not
/// refused when the user's budget is used up.
pub const REQUESTS_PAID_BY_OPEN: usize = 16 * KIB;

/// The most output windows one connection may hold: channels the target opens
/// count from before the client is asked, and closed ones until their output
/// is gone, so a little more than [`MAX_CHANNELS_PER_CONNECTION`].
const MAX_OUTPUTS_PER_CONNECTION: usize = 2 * MAX_CHANNELS_PER_CONNECTION;

/// The largest SSH packet russh takes in; each end of a connection has a
/// buffer that keeps the size of the largest it has seen.
const LARGEST_PACKET: usize = 256 * KIB;

/// The largest request [`WRITE_BUFFERS`] has room for. A larger one is paid for
/// apart ([`ConnectionMemory::room_for_request`]).
const ORDINARY_REQUEST: usize = 32 * KIB;

/// The least that the other end of a channel must take in one packet (its
/// maximum packet size), or the channel is refused. A piece of output is sealed
/// in one go, cut up into such packets, each [`PACKET_OVERHEAD`] longer than
/// what it carries: in packets of one byte it would take more than thirty times
/// its size. Clients and servers in use take 16 KiB or more.
pub const SMALLEST_PACKET: u32 = 1024;

/// What a packet of channel data is longer than its data: the channel's number
/// and the lengths, the padding, and the longest code that authenticates it.
const PACKET_OVERHEAD: usize = 128;

/// The most messages that wait for russh to put them into one batch, each a
/// packet of its own however small: the length of its queue. More only get into
/// the same batch if they follow while it is being made.
const BATCH_MESSAGES: usize = 100;

/// Packets collected to be written to one socket: russh writes them once there
/// are 32 KiB, to which one more message may be added, a request or a piece of
/// data cut up into packets. It collects them in one buffer and seals them,
/// which makes them longer, into another; both keep the size they had, which
/// may be twice what they were needed for.
const WRITE_BUFFERS: usize = WRITE_BUFFER_COPIES
    * (32 * KIB
        + ORDINARY_REQUEST
        + (ORDINARY_REQUEST / SMALLEST_PACKET as usize + BATCH_MESSAGES) * PACKET_OVERHEAD);
const WRITE_BUFFER_COPIES: usize = 2 * 2;

/// The target menu: two copies of the largest screen it draws, of which each
/// cell takes up to 80 bytes.
pub const MENU_COST: usize = 2 * 80 * MAX_MENU_COLS as usize * MAX_MENU_ROWS as usize;

/// The most messages from the target on their way to the client. Output in them
/// is counted with its channel, and what an open names in [`OPENS_WAITING`].
const EVENTS: usize =
    EVENT_QUEUE_CAPACITY + SESSION_EVENT_QUEUE + OUTBOUND_DATA_SLOTS + RUSSH_EVENT_BUFFER;

/// What one of them takes besides the text it may carry.
const EVENT_COST: usize = 256;

const _: () = assert!(size_of::<crate::RCEvent>() <= EVENT_COST);

/// What a connection takes besides its channels: the packet buffers towards
/// the client and the target, the queues between them, the forwarding requests
/// waiting for the target, and the target's opens waiting for the client.
pub const CONNECTION_COST: usize = 2 * (LARGEST_PACKET + WRITE_BUFFERS)
    + EVENTS * (EVENT_COST + MAX_EXIT_TEXT)
    + MAX_WAITING_FORWARDS * MAX_FORWARD_NAME
    + OPENS_WAITING;

/// What each jump host adds: its packet buffers, and the window of the channel
/// that carries the connection to the next one, whose buffer may be twice what
/// it holds.
const JUMP_HOST_COST: usize = LARGEST_PACKET + WRITE_BUFFERS + 2 * JUMP_HOST_WINDOW as usize;

/// Everyone's on this node. One for the process, so that it holds on when the
/// SSH listener is started anew.
pub static NODE_MEMORY: LazyLock<NodeMemory> = LazyLock::new(NodeMemory::default);

/// Whom memory is counted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryHolder {
    User(UserId),
    /// Whoever holds the ticket. It counts for the user the ticket stands for
    /// too.
    Ticket(Uuid, UserId),
}

type Holders = Mutex<HashMap<MemoryHolder, Weak<UserMemory>>>;

/// The budgets of the users who have a connection to this node.
#[derive(Default)]
pub struct NodeMemory(Arc<Holders>);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl NodeMemory {
    /// The one budget for all of `holder`'s connections, made with the first
    /// of them and gone with the last. `name` is for the log.
    pub fn of(&self, holder: MemoryHolder, name: &str) -> Arc<UserMemory> {
        let owner = match holder {
            MemoryHolder::User(_) => None,
            MemoryHolder::Ticket(_, user) => Some(self.of(MemoryHolder::User(user), name)),
        };
        let mut holders = lock(&self.0);
        if let Some(memory) = holders.get(&holder).and_then(Weak::upgrade) {
            return memory;
        }
        let (all, total, windows) = if let Some(owner) = &owner {
            let limit = USER_BUDGET / TICKET_PART;
            let all = Budget::new(limit);
            let total = Budget::part_of(vec![all.clone(), owner.total.clone()], limit);
            let windows = Budget::part_of(
                vec![all.clone(), owner.windows.clone()],
                USER_WINDOW_POOL / TICKET_PART,
            );
            (all, total, windows)
        } else {
            let total = Budget::new(USER_BUDGET);
            let windows = Budget::part_of(vec![total.clone()], USER_WINDOW_POOL);
            (total.clone(), total, windows)
        };
        let memory = Arc::new(UserMemory {
            holder,
            name: name.to_owned(),
            all,
            total,
            windows,
            owner,
            refusing: AtomicBool::new(false),
            holders: Arc::downgrade(&self.0),
        });
        holders.insert(holder, Arc::downgrade(&memory));
        memory
    }

    #[cfg(test)]
    pub fn holders(&self) -> usize {
        lock(&self.0).len()
    }
}

/// What one user's connections to this node hold, or those made with one
/// ticket.
pub struct UserMemory {
    holder: MemoryHolder,
    name: String,
    /// All that is taken: [`USER_BUDGET`], or a ticket's part of it.
    all: Arc<Budget>,
    /// What is reserved is taken of this: for a user `all`, for a ticket a
    /// part of its `all` and of the user's.
    total: Arc<Budget>,
    /// [`USER_WINDOW_POOL`], part of `all`; for a ticket also of the user's.
    windows: Arc<Budget>,
    /// The user a ticket stands for.
    owner: Option<Arc<Self>>,
    /// Opens are being refused, and it was logged.
    refusing: AtomicBool,
    holders: Weak<Holders>,
}

impl UserMemory {
    /// `needed` was refused: said in the log for the ticket if that much is
    /// not left of its part, and else for the user.
    fn refused(&self, needed: usize) {
        if let Some(owner) = &self.owner
            && self.all.used().saturating_add(needed) <= self.all.limit()
        {
            owner.refused(needed);
            return;
        }
        if !self.refusing.swap(true, Ordering::SeqCst) {
            warn!(
                user = %self.name,
                limit_mib = self.all.limit().div_ceil(MIB),
                with_ticket = self.owner.is_some(),
                "Refusing new SSH channels: this user's connections hold as much memory as one user may on this node, or those with one ticket as much as it may"
            );
        }
    }

    /// An open was admitted. The next refusal is logged again only once a good
    /// part of the budget has come back, so that a user at the limit who
    /// closes and opens channels does not fill the log.
    fn admitted(&self) {
        if self.all.used() < self.all.limit() / 8 * 7 {
            self.refusing.store(false, Ordering::SeqCst);
        }
        if let Some(owner) = &self.owner {
            owner.admitted();
        }
    }

    /// Whether another connection would be let in now. `false` is logged, as
    /// for the connection that is then closed.
    pub fn has_room(&self) -> bool {
        let room = self.total.share().resize(CONNECTION_COST);
        if !room {
            self.refused(CONNECTION_COST);
        }
        room
    }

    /// What is taken in all, and of that by windows and requests.
    #[cfg(test)]
    pub fn used(&self) -> (usize, usize) {
        (self.total.used(), self.windows.used())
    }

    #[cfg(test)]
    pub fn budgets(&self) -> (Arc<Budget>, Arc<Budget>) {
        (self.total.clone(), self.windows.clone())
    }
}

impl Drop for UserMemory {
    fn drop(&mut self) {
        let Some(holders) = self.holders.upgrade() else {
            return;
        };
        let mut holders = lock(&holders);
        // Unless a connection made meanwhile has started a new one.
        if holders
            .get(&self.holder)
            .is_some_and(|memory| memory.strong_count() == 0)
        {
            holders.remove(&self.holder);
        }
    }
}

/// What the connection has reserved whatever its windows grow to.
#[derive(Default)]
struct Fixed {
    inputs: usize,
    outputs: usize,
    jump_hosts: usize,
    /// The size of the largest request, beyond [`ORDINARY_REQUEST`].
    large_request: usize,
    /// The target menu is on the client's screens.
    menu: bool,
    /// Of the user's budget, once there is a user.
    share: Option<Share>,
}

impl Fixed {
    /// A channel's two directions start and end apart, but almost always there
    /// is one of each: room for the output is reserved with the input, so that
    /// a channel whose open was admitted is as a rule not refused at the target.
    /// It still can be: while the output of an ended channel is on its way, a
    /// new channel's input is matched with that output, and its own needs more.
    fn cost(&self) -> usize {
        CONNECTION_COST
            + self.jump_hosts * JUMP_HOST_COST
            + self.large_request * WRITE_BUFFER_COPIES
            + usize::from(self.menu) * MENU_COST
            + self.inputs * CHANNEL_INPUT_COST
            + self.inputs.max(self.outputs) * CHANNEL_OUTPUT_COST
    }
}

/// What one connection holds, both ways, and its part in its user's budget.
/// Without a user, only the connection's own limits apply.
pub struct ConnectionMemory {
    /// Input windows beyond the first: [`CONNECTION_WINDOW_POOL`].
    pub windows: Arc<Budget>,
    /// Requests waiting for the target: [`CONNECTION_REQUEST_LIMIT`].
    pub requests: Arc<Budget>,
    /// Output windows beyond the first: [`CONNECTION_OUTPUT_POOL`].
    pub outputs: Arc<Budget>,
    /// Names in the target's opens that wait for the client: [`OPENS_WAITING`],
    /// part of [`CONNECTION_COST`].
    pub opens: Arc<Budget>,
    /// How the target's output gets on towards the client.
    pub progress: OutputProgress,
    fixed: Mutex<Fixed>,
    user: OnceLock<Arc<UserMemory>>,
}

impl Default for ConnectionMemory {
    fn default() -> Self {
        Self {
            windows: Budget::new(CONNECTION_WINDOW_POOL),
            requests: Budget::new(CONNECTION_REQUEST_LIMIT),
            outputs: Budget::new(CONNECTION_OUTPUT_POOL),
            opens: Budget::new(OPENS_WAITING),
            progress: OutputProgress::default(),
            fixed: Mutex::default(),
            user: OnceLock::new(),
        }
    }
}

impl ConnectionMemory {
    /// Counts the connection for `user`, from its sign-in on: before it has
    /// any channel. `false`, logged, when there is no room for it: it is to be
    /// closed, and meanwhile has no channels.
    pub fn count_for(&self, user: Arc<UserMemory>) -> bool {
        let mut fixed = lock(&self.fixed);
        if self.user.get().is_some_and(|now| Arc::ptr_eq(now, &user)) {
            return true;
        }
        let joined = self.windows.join(user.windows.clone())
            && self.outputs.join(user.windows.clone())
            && fixed.share.is_none();
        if !joined {
            error!(user = %user.name, "The connection's memory is already counted for someone");
            return true;
        }
        let mut share = user.total.share();
        let cost = fixed.cost();
        let admitted = share.resize(cost);
        fixed.share = Some(share);
        if !admitted {
            user.refused(cost);
        }
        let _ = self.user.set(user);
        admitted
    }

    /// The user's budget for windows and requests, if there is a user.
    pub fn user_windows(&self) -> Option<Arc<Budget>> {
        self.user.get().map(|user| user.windows.clone())
    }

    /// A share for a screen kept of a terminal, to read its commands from or for
    /// its recording. Without a user there is no limit.
    pub fn screen_share(&self) -> Share {
        self.user.get().map_or_else(
            || Budget::new(usize::MAX).share(),
            |user| user.total.share(),
        )
    }

    /// Makes `change` and reserves what it costs, or does neither.
    fn reserve(&self, change: impl FnOnce(&mut Fixed)) -> bool {
        let mut fixed = lock(&self.fixed);
        let before = (
            fixed.inputs,
            fixed.outputs,
            fixed.jump_hosts,
            fixed.large_request,
            fixed.menu,
        );
        change(&mut fixed);
        let cost = fixed.cost();
        let needed = cost.saturating_sub(fixed.share.as_ref().map_or(0, Share::amount));
        let admitted = fixed.share.as_mut().is_none_or(|share| share.resize(cost));
        if !admitted {
            (
                fixed.inputs,
                fixed.outputs,
                fixed.jump_hosts,
                fixed.large_request,
                fixed.menu,
            ) = before;
        }
        drop(fixed);
        if let Some(user) = self.user.get() {
            if admitted {
                user.admitted();
            } else {
                user.refused(needed);
            }
        }
        admitted
    }

    /// Makes `change`, after which less is needed, and gives the rest back.
    fn release(&self, change: impl FnOnce(&mut Fixed)) {
        let mut fixed = lock(&self.fixed);
        change(&mut fixed);
        let cost = fixed.cost();
        if let Some(share) = &mut fixed.share {
            share.shrink_to(cost);
        }
    }

    /// Room for one more channel's input and output; `None`, logged, when the
    /// user has none left.
    pub fn input_place(self: &Arc<Self>) -> Option<ChannelPlace> {
        self.reserve(|fixed| fixed.inputs += 1)
            .then(|| ChannelPlace {
                memory: self.clone(),
                output: false,
            })
    }

    /// Room for the output of a channel at the target, which is that reserved
    /// with its input if the client opened it.
    pub fn output_place(self: &Arc<Self>) -> Option<ChannelPlace> {
        if lock(&self.fixed).outputs >= MAX_OUTPUTS_PER_CONNECTION {
            warn!("Refusing a channel: the connection has too many at its target");
            return None;
        }
        self.reserve(|fixed| fixed.outputs += 1)
            .then(|| ChannelPlace {
                memory: self.clone(),
                output: true,
            })
    }

    /// Room for a connection through `count` jump hosts, in place of any
    /// before it; `false` when the user has none left.
    pub fn use_jump_hosts(&self, count: usize) -> bool {
        self.reserve(|fixed| fixed.jump_hosts = count)
    }

    /// Room for a request of `size` bytes in the buffers it is written to the
    /// target from. They keep their size, so it is held while the connection
    /// lasts; `false` when the user has none left.
    pub fn room_for_request(&self, size: usize) -> bool {
        let large = size.saturating_sub(ORDINARY_REQUEST);
        large <= lock(&self.fixed).large_request
            || self.reserve(|fixed| fixed.large_request = fixed.large_request.max(large))
    }

    /// Room for the target menu, of which a connection has one; `None` when the
    /// user has none left.
    pub fn menu_place(self: &Arc<Self>) -> Option<MenuPlace> {
        self.reserve(|fixed| fixed.menu = true)
            .then(|| MenuPlace(self.clone()))
    }
}

/// Room for the target menu, given back when dropped.
pub struct MenuPlace(Arc<ConnectionMemory>);

impl Drop for MenuPlace {
    fn drop(&mut self) {
        self.0.release(|fixed| fixed.menu = false);
    }
}

/// Room for one direction of a channel, given back when dropped.
pub struct ChannelPlace {
    memory: Arc<ConnectionMemory>,
    output: bool,
}

impl ChannelPlace {
    /// A share of what the connection's output windows may grow by.
    pub fn output_share(&self) -> Share {
        self.memory.outputs.share()
    }

    pub fn progress(&self) -> &OutputProgress {
        &self.memory.progress
    }
}

impl std::fmt::Debug for ChannelPlace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelPlace")
    }
}

impl Drop for ChannelPlace {
    fn drop(&mut self) {
        self.memory.release(|fixed| {
            let count = if self.output {
                &mut fixed.outputs
            } else {
                &mut fixed.inputs
            };
            *count = count.saturating_sub(1);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder() -> MemoryHolder {
        MemoryHolder::User(UserId(Uuid::new_v4()))
    }

    fn connection(user: &Arc<UserMemory>) -> Arc<ConnectionMemory> {
        let memory = Arc::new(ConnectionMemory::default());
        assert!(memory.count_for(user.clone()));
        memory
    }

    /// A user has one budget for all their connections; an entry lasts as long as a connection of theirs.
    #[test]
    fn a_holder_has_one_budget_while_connected() {
        let node = NodeMemory::default();
        let id = Uuid::new_v4();
        let one = node.of(MemoryHolder::User(UserId(id)), "a");
        assert!(Arc::ptr_eq(
            &one,
            &node.of(MemoryHolder::User(UserId(id)), "a")
        ));
        assert!(!Arc::ptr_eq(&one, &node.of(holder(), "a")));
        assert_eq!(node.holders(), 1, "the other is gone again");
        let connection = connection(&one);
        drop(one);
        assert_eq!(node.holders(), 1);
        drop(connection);
        assert_eq!(node.holders(), 0);
    }

    /// Room for a channel's output comes with its input, and is not taken
    /// twice; each part comes back once it has ended, the rest with the
    /// connection.
    #[test]
    fn a_connection_reserves_what_its_channels_need() {
        let user = NodeMemory::default().of(holder(), "a");
        let memory = connection(&user);
        let used = || user.used().0 - CONNECTION_COST;
        assert_eq!(used(), 0);

        let input = memory.input_place().unwrap();
        assert_eq!(used(), CHANNEL_INPUT_COST + CHANNEL_OUTPUT_COST);
        let output = memory.output_place().unwrap();
        assert_eq!(used(), CHANNEL_INPUT_COST + CHANNEL_OUTPUT_COST);
        drop(input);
        assert_eq!(used(), CHANNEL_OUTPUT_COST);
        drop(output);
        assert_eq!(used(), 0);

        assert!(memory.use_jump_hosts(2));
        assert_eq!(used(), 2 * JUMP_HOST_COST);
        assert!(memory.use_jump_hosts(0));
        assert_eq!(used(), 0);

        let window = memory.windows.take(1000).unwrap();
        assert_eq!(user.used(), (CONNECTION_COST + 1000, 1000));
        let place = memory.output_place().unwrap();
        drop(memory);
        assert!(user.used().0 > CONNECTION_COST, "the channel holds it");
        drop((window, place));
        assert_eq!(user.used(), (0, 0));
    }

    /// At the limit places are refused, taking nothing, on every connection of
    /// the user, one made at the limit included, until something ends.
    #[test]
    fn places_are_refused_at_the_limit_until_something_ends() {
        let node = NodeMemory::default();
        let user = node.of(holder(), "a");
        let one = connection(&user);
        let mut places: Vec<_> = std::iter::from_fn(|| one.input_place()).collect();
        let used = user.used().0;
        assert!(used <= USER_BUDGET && used + CONNECTION_COST > USER_BUDGET);
        assert!(user.refusing.load(Ordering::SeqCst));

        let late = Arc::new(ConnectionMemory::default());
        assert!(!late.count_for(user.clone()));
        assert!(late.input_place().is_none() && one.output_place().is_some());
        assert!(!one.use_jump_hosts(1));
        assert_eq!(user.used().0, used);
        let other = connection(&node.of(holder(), "b"));
        assert!(other.input_place().is_some(), "another user's own");

        places.truncate(places.len() - CONNECTION_COST / CHANNEL_INPUT_COST - 2);
        drop(late.input_place().expect("room for it and its connection"));
        assert!(user.refusing.load(Ordering::SeqCst), "still near the limit");
        places.truncate(places.len() / 2);
        drop(one.input_place().unwrap());
        assert!(!user.refusing.load(Ordering::SeqCst), "logged anew");
    }

    /// What a ticket's connections hold is the user's too, and at most a
    /// quarter of what the user may have, half of that for windows.
    #[test]
    fn a_ticket_takes_part_of_its_users_budget() {
        let node = NodeMemory::default();
        let id = UserId(Uuid::new_v4());
        let ticket = || node.of(MemoryHolder::Ticket(Uuid::new_v4(), id), "a");
        let one = ticket();
        let user = node.of(MemoryHolder::User(id), "a");
        let connections: Vec<_> = (0..3).map(|_| connection(&one)).collect();
        assert_eq!(user.used(), (3 * CONNECTION_COST, 0));
        let mut windows: Vec<_> = connections.iter().map(|c| c.windows.share()).collect();
        for share in &mut windows {
            while share.resize(share.amount() + 1024) {}
        }
        assert_eq!(user.used().1, USER_WINDOW_POOL / 4);
        assert_eq!(user.used().0, 3 * CONNECTION_COST + USER_WINDOW_POOL / 4);
        let mut places = Vec::new();
        for connection in &connections {
            places.extend(std::iter::from_fn(|| connection.input_place()));
        }
        let used = user.used().0;
        assert!(used <= USER_BUDGET / 4 && used + CONNECTION_COST > USER_BUDGET / 4);
        let refusing = |memory: &UserMemory| memory.refusing.load(Ordering::SeqCst);
        assert!(refusing(&one) && !refusing(&user));

        // The user and another ticket go on, within the user's budget.
        let others = [connection(&user), connection(&ticket())];
        for other in &others {
            places.push(other.input_place().unwrap());
        }
        places.extend(std::iter::from_fn(|| others[0].input_place()));
        assert!(refusing(&user));
        assert!(others[1].input_place().is_none());
        assert!(user.used().0 <= USER_BUDGET);
        drop((places, windows, connections, others, one));
        assert_eq!(user.used(), (0, 0));
        drop(user);
        assert_eq!(node.holders(), 0);
    }

    /// The buffers a large request goes through are paid for once, for as long
    /// as the connection lasts.
    #[test]
    fn a_large_request_makes_the_connection_cost_more() {
        let user = NodeMemory::default().of(holder(), "a");
        let memory = connection(&user);
        for (size, more) in [(32, 0), (100, 68), (50, 68), (132, 100)] {
            assert!(memory.room_for_request(size * KIB));
            assert_eq!(user.used().0, CONNECTION_COST + 4 * more * KIB);
        }
        let _all = user.total.take(USER_BUDGET - user.used().0).unwrap();
        assert!(memory.room_for_request(132 * KIB));
        assert!(!memory.room_for_request(133 * KIB));
    }

    #[test]
    fn a_menu_counts_while_it_is_shown() {
        let user = NodeMemory::default().of(holder(), "a");
        let memory = connection(&user);
        for _ in 0..2 {
            let _place = memory.menu_place().unwrap();
            assert_eq!(user.used().0, CONNECTION_COST + MENU_COST);
        }
        assert_eq!(user.used().0, CONNECTION_COST);
        let _all = user.total.take(USER_BUDGET - user.used().0).unwrap();
        assert!(memory.menu_place().is_none());
    }

    /// The numbers docs/COVE.md gives.
    #[test]
    fn the_documented_numbers_hold() {
        let tenths = |bytes: usize| (bytes * 10 + MIB / 2) / MIB;
        assert_eq!((tenths(CONNECTION_COST), tenths(JUMP_HOST_COST)), (15, 16));
        let channel = CHANNEL_INPUT_COST + CHANNEL_OUTPUT_COST;
        assert_eq!(channel * 100 / MIB, 24);
        let connections = USER_BUDGET / (CONNECTION_COST + channel);
        assert!((140..150).contains(&connections), "{connections}");
        assert_eq!(tenths(MENU_COST), 29);
    }

    /// However far windows have grown, there is room for channels to open.
    #[test]
    fn grown_windows_leave_room_for_channels() {
        let user = NodeMemory::default().of(holder(), "a");
        let connections: Vec<_> = (0..20).map(|_| connection(&user)).collect();
        let mut shares: Vec<_> = connections
            .iter()
            .flat_map(|c| [c.windows.share(), c.outputs.share()])
            .collect();
        for share in &mut shares {
            while share.resize(share.amount() + 1024) {}
        }
        assert_eq!(user.used().1, USER_WINDOW_POOL);
        assert!(connections.iter().all(|c| c.input_place().is_some()));
    }
}
