//! What one user's connections may make this node hold for them, whatever the
//! protocol. It is counted per node: nothing is shared between nodes.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};

use tracing::warn;
use uuid::Uuid;
use warpgate_common::UserId;

use crate::ScreenRoom;
use crate::memory_budget::{Budget, Share};

const MIB: usize = 1024 * 1024;

/// The most this node holds for one user.
pub const USER_MEMORY_LIMIT: usize = 256 * MIB;

/// Of what a user has, one ticket's connections get this part at most, so that
/// whoever was given a ticket leaves room for its owner.
const TICKET_PART: usize = 4;

/// What of it is handed out. The rest pays for the messages that carry what
/// grown windows let in, a queued SSH message for every 32 KiB.
pub const USER_BUDGET: usize = 254 * MIB;

/// What the windows of all the user's channels may add up to beyond their
/// first ones, with the requests waiting for targets.
pub const USER_WINDOW_POOL: usize = 128 * MIB;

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

impl MemoryHolder {
    /// `ticket` is the one that `user` came with, if any.
    pub fn new(user: UserId, ticket: Option<Uuid>) -> Self {
        ticket.map_or(Self::User(user), |ticket| Self::Ticket(ticket, user))
    }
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

    #[cfg(any(test, feature = "test-util"))]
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
    /// The budget that what is reserved is taken of.
    pub const fn total(&self) -> &Arc<Budget> {
        &self.total
    }

    /// The budget for what windows grow to, and for waiting requests.
    pub const fn windows(&self) -> &Arc<Budget> {
        &self.windows
    }

    /// Room for a screen kept of a terminal, to read its commands from or for
    /// its recording. It holds on to this budget: a screen that outlives the
    /// connection it was made for still counts with the user's next ones.
    pub fn screen_room(self: &Arc<Self>) -> Box<dyn ScreenRoom> {
        Box::new(UserScreenRoom {
            share: self.total.share(),
            _user: self.clone(),
        })
    }

    /// For the log.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `needed` was refused: said in the log for the ticket if that much is
    /// not left of its part, and else for the user.
    pub fn refused(&self, needed: usize) {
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
    pub fn admitted(&self) {
        if self.all.used() < self.all.limit() / 8 * 7 {
            self.refusing.store(false, Ordering::SeqCst);
        }
        if let Some(owner) = &self.owner {
            owner.admitted();
        }
    }

    /// Whether another connection, which takes `cost`, would be let in now. `false` is logged, as
    /// for the connection that is then closed.
    pub fn has_room(&self, cost: usize) -> bool {
        let room = self.total.share().resize(cost);
        if !room {
            self.refused(cost);
        }
        room
    }

    /// What is taken in all, and of that by windows and requests.
    #[cfg(any(test, feature = "test-util"))]
    pub fn used(&self) -> (usize, usize) {
        (self.total.used(), self.windows.used())
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn budgets(&self) -> (Arc<Budget>, Arc<Budget>) {
        (self.total.clone(), self.windows.clone())
    }

    /// Whether an open was refused, and none admitted since that resets it.
    #[cfg(any(test, feature = "test-util"))]
    pub fn is_refusing(&self) -> bool {
        self.refusing.load(Ordering::SeqCst)
    }
}

struct UserScreenRoom {
    share: Share,
    _user: Arc<UserMemory>,
}

impl ScreenRoom for UserScreenRoom {
    fn resize(&mut self, bytes: usize) -> bool {
        self.share.resize(bytes)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A screen counts with what its user makes later, whatever else is gone.
    #[test]
    fn a_screen_keeps_its_users_budget() {
        let node = NodeMemory::default();
        let (user, ticket) = (UserId(Uuid::new_v4()), Uuid::new_v4());
        for (ticket, limit) in [
            (None, USER_BUDGET),
            (Some(ticket), USER_BUDGET / TICKET_PART),
        ] {
            let room = || node.of(MemoryHolder::new(user, ticket), "a").screen_room();
            let mut first = room();
            assert!(first.resize(limit));
            let mut second = room();
            assert!(!second.resize(1));
            drop(first);
            assert!(second.resize(limit) && !second.resize(limit + 1));
            drop(second);
            assert_eq!(node.holders(), 0);
        }
    }
}
