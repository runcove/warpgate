//! Limits on what a connection, and all of one user's connections together, may
//! take, and shares of them that go back by themselves: a [`Share`] can only be
//! had from a [`Budget`], and returns what it holds when dropped, once.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use warpgate_core::ScreenRoom;

/// So many bytes, handed out as [`Share`]s. A budget may be part of larger ones
/// (its parents): what is taken of it is then taken of all, or of none.
#[derive(Debug)]
pub struct Budget {
    limit: usize,
    used: AtomicUsize,
    parents: OnceLock<Vec<Arc<Self>>>,
}

impl Budget {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
            parents: OnceLock::new(),
        })
    }

    /// A budget that is part of each of `parents`, of which none may be part
    /// of another: it would be taken of twice.
    pub fn part_of(parents: Vec<Arc<Self>>, limit: usize) -> Arc<Self> {
        let budget = Self::new(limit);
        let _ = budget.parents.set(parents);
        budget
    }

    /// Makes this budget part of `parent`. Only while nothing is taken of it,
    /// and only once: returns whether it did.
    pub fn join(&self, parent: Arc<Self>) -> bool {
        self.used() == 0 && self.parents.set(vec![parent]).is_ok()
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::SeqCst)
    }

    pub const fn limit(&self) -> usize {
        self.limit
    }

    fn parents(&self) -> &[Arc<Self>] {
        self.parents.get().map_or(&[], Vec::as_slice)
    }

    /// What is free here and in every budget this one is part of.
    fn free(&self) -> usize {
        let free = self.limit.saturating_sub(self.used());
        self.parents()
            .iter()
            .fold(free, |free, parent| free.min(parent.free()))
    }

    /// Takes `amount` here and of the parents; takes nothing if it is not free
    /// in all of them.
    fn reserve(&self, amount: usize) -> bool {
        let taken = self
            .used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                used.checked_add(amount).filter(|used| *used <= self.limit)
            })
            .is_ok();
        if !taken {
            return false;
        }
        for (index, parent) in self.parents().iter().enumerate() {
            if !parent.reserve(amount) {
                for taken in self.parents().iter().take(index) {
                    taken.release(amount);
                }
                self.used.fetch_sub(amount, Ordering::SeqCst);
                return false;
            }
        }
        true
    }

    /// Gives `amount` back, here and to the parents.
    fn release(&self, amount: usize) {
        self.used.fetch_sub(amount, Ordering::SeqCst);
        for parent in self.parents() {
            parent.release(amount);
        }
    }

    /// A share of `amount`, or `None` when less than that is free.
    pub fn take(self: &Arc<Self>, amount: usize) -> Option<Share> {
        self.reserve(amount).then(|| Share {
            budget: self.clone(),
            amount,
        })
    }

    /// A share of nothing yet, to grow later.
    pub fn share(self: &Arc<Self>) -> Share {
        Share {
            budget: self.clone(),
            amount: 0,
        }
    }
}

/// Part of a [`Budget`], given back when dropped.
#[derive(Debug)]
pub struct Share {
    budget: Arc<Budget>,
    amount: usize,
}

impl Share {
    pub const fn amount(&self) -> usize {
        self.amount
    }

    /// Grows by at most `limit`, and never past what then remains free, so
    /// that `n` shares that all want more settle at `1 / (n + 1)` of the
    /// budget each, and one that comes later still finds some. Returns by how
    /// much it grew.
    pub fn grow(&mut self, limit: usize) -> usize {
        let more = (self.budget.free().saturating_sub(self.amount) / 2).min(limit);
        // Another share may have taken it meanwhile: this one grows next time.
        if !self.budget.reserve(more) {
            return 0;
        }
        self.amount += more;
        more
    }

    /// Changes what the share holds to `amount`; changes nothing, and returns
    /// `false`, when that is more than is free.
    pub fn resize(&mut self, amount: usize) -> bool {
        let more = amount.saturating_sub(self.amount);
        if !self.budget.reserve(more) {
            return false;
        }
        self.amount += more;
        self.shrink_to(amount);
        true
    }

    /// The other half of [`Self::grow`]: gives back at most `limit` of what
    /// the share holds beyond what is free. Returns how much it gave back.
    pub fn yield_back(&mut self, limit: usize) -> usize {
        let free = self.budget.free();
        let less = (self.amount.saturating_sub(free) / 2).min(limit);
        self.shrink_to(self.amount - less);
        less
    }

    /// Gives back all but `amount`; does nothing if it holds no more.
    pub fn shrink_to(&mut self, amount: usize) {
        let less = self.amount.saturating_sub(amount);
        self.amount -= less;
        self.budget.release(less);
    }
}

impl ScreenRoom for Share {
    fn resize(&mut self, bytes: usize) -> bool {
        Self::resize(self, bytes)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.shrink_to(0);
    }
}

/// What a request waiting for the target takes, of its channel's limit, of the
/// connection's and of the user's. It travels behind the request, and is given back once
/// the request was passed to the target, or dropped with the channel.
#[derive(Debug, Clone)]
pub struct RequestCharge {
    _shares: Arc<(Share, Share, Share)>,
}

/// The limits that [`RequestCharge`]s of one channel are taken from.
pub struct RequestBudgets {
    channel: Arc<Budget>,
    connection: Arc<Budget>,
    /// The user's budget, or no limit of its own where there is none.
    user: Arc<Budget>,
    /// Paid for by the channel's open, for when the user's budget is used up.
    prepaid: Arc<Budget>,
}

impl RequestBudgets {
    pub fn new(
        channel_limit: usize,
        connection: Arc<Budget>,
        user: Option<Arc<Budget>>,
        prepaid: usize,
    ) -> Self {
        Self {
            channel: Budget::new(channel_limit),
            connection,
            user: user.unwrap_or_else(|| Budget::new(usize::MAX)),
            prepaid: Budget::new(prepaid),
        }
    }

    /// `None`, taking nothing, when a limit would be passed.
    pub fn charge(&self, cost: usize) -> Option<RequestCharge> {
        let shares = (
            self.channel.take(cost)?,
            self.connection.take(cost)?,
            self.user.take(cost).or_else(|| self.prepaid.take(cost))?,
        );
        Some(RequestCharge {
            _shares: Arc::new(shares),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_is_given_back_once() {
        let budget = Budget::new(100);
        let mut a = budget.take(60).unwrap();
        assert!(budget.take(41).is_none(), "past the limit");
        let b = budget.take(40).unwrap();
        a.shrink_to(10);
        assert_eq!(budget.used(), 50);
        drop(a);
        assert_eq!(budget.used(), 40);
        drop(b);
        assert_eq!(budget.used(), 0);
    }

    /// Shares that all want more end up equal, with as much left free, and
    /// make room when another comes.
    #[test]
    fn growing_shares_settle_at_equal_parts() {
        let budget = Budget::new(1_000);
        let mut shares = vec![budget.share(), budget.share(), budget.share()];
        let settle = |shares: &mut Vec<Share>| {
            for _ in 0..100 {
                for share in shares.iter_mut() {
                    share.grow(1_000);
                    share.yield_back(1_000);
                }
            }
        };
        settle(&mut shares);
        for share in &shares {
            assert!((245..=255).contains(&share.amount()), "{}", share.amount());
        }
        shares.push(budget.share());
        settle(&mut shares);
        for share in &shares {
            assert!((195..=205).contains(&share.amount()), "{}", share.amount());
        }
        drop(shares);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn a_refused_charge_takes_nothing() {
        let connection = Budget::new(100);
        let one = RequestBudgets::new(80, connection.clone(), None, 0);
        let two = RequestBudgets::new(80, connection.clone(), None, 0);
        let held = one.charge(80).unwrap();
        assert!(one.charge(1).is_none(), "past the channel's limit");
        assert!(two.charge(21).is_none(), "past the connection's limit");
        assert_eq!((two.channel.used(), connection.used()), (0, 80));
        let copy = held.clone();
        drop(held);
        assert_eq!(connection.used(), 80, "a copy is still held");
        drop(copy);
        assert_eq!((one.channel.used(), connection.used()), (0, 0));
    }

    /// What is taken of a part is taken of the whole, or of neither, and
    /// given back to both.
    #[test]
    fn a_part_takes_of_both_or_neither() {
        let whole = Budget::new(100);
        let (one, two) = (
            Budget::part_of(vec![whole.clone()], 80),
            Budget::part_of(vec![whole.clone()], 80),
        );
        let mut held = one.take(70).unwrap();
        assert!(two.take(31).is_none(), "past the whole's limit");
        assert_eq!((two.used(), whole.used()), (0, 70));
        assert!(one.take(11).is_none(), "past its own limit");
        assert_eq!((one.used(), whole.used()), (70, 70));

        let mut share = two.share();
        assert_eq!(share.grow(100), 15, "half of what the whole has free");
        assert!(!share.resize(31) && share.amount() == 15);
        assert!(held.resize(60) && share.resize(40));
        assert_eq!(share.yield_back(100), 20, "the whole has nothing free");
        assert!(!one.join(Budget::new(1)), "already part of one");
        drop((held, share));
        assert_eq!((one.used(), two.used(), whole.used()), (0, 0, 0));
    }

    /// A part of two takes of both or of none, whichever is full.
    #[test]
    fn a_part_of_two_takes_of_all_or_none() {
        for (one, two) in [(50, 100), (100, 50)] {
            let (one, two) = (Budget::new(one), Budget::new(two));
            let part = Budget::part_of(vec![one.clone(), two.clone()], 100);
            assert!(part.take(51).is_none());
            assert_eq!((part.used(), one.used(), two.used()), (0, 0, 0));
            let held = part.take(40).unwrap();
            assert_eq!((one.used(), two.used()), (40, 40));
            assert_eq!(part.share().grow(100), 5);
            drop(held);
            assert_eq!((part.used(), one.used(), two.used()), (0, 0, 0));
        }
    }

    /// With the user's budget used up a channel's requests still go through,
    /// as far as its open has paid for them.
    #[test]
    fn requests_fall_back_on_what_the_open_paid_for() {
        let (connection, user) = (Budget::new(100), Budget::new(50));
        let requests = RequestBudgets::new(100, connection.clone(), Some(user.clone()), 20);
        let held = (requests.charge(50).unwrap(), requests.charge(20).unwrap());
        assert!(requests.charge(1).is_none());
        assert_eq!((connection.used(), user.used()), (70, 50));
        drop(held);
        assert_eq!((connection.used(), user.used()), (0, 0));
        assert_eq!(requests.prepaid.used(), 0);
    }
}
