//! The limits on requests that wait for the target.

use std::sync::Arc;

pub use warpgate_core::memory_budget::{Budget, Share};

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
