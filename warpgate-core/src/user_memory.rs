//! What one user's connections may make this node hold for them, whatever the
//! protocol. It is counted per node: nothing is shared between nodes.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};

use tracing::warn;
use uuid::Uuid;
use warpgate_common::UserId;

use crate::memory_budget::Budget;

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
