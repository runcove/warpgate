//! How a connection's output from its target gets on towards the client, for
//! the end of the connection: what the target sent before it went still has to
//! reach a client that reads slowly, but a client that does not read must not
//! hold the session for good.

use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Moved {
    /// Output passed on and not yet sent to the client.
    held: usize,
    /// How often output was sent to the client.
    sent: u64,
}

/// One connection's output, over all its channels.
pub struct OutputProgress {
    moved: watch::Sender<Moved>,
    target_gone: CancellationToken,
}

impl Default for OutputProgress {
    fn default() -> Self {
        Self {
            moved: watch::Sender::default(),
            target_gone: CancellationToken::new(),
        }
    }
}

impl OutputProgress {
    pub(super) fn hold(&self, len: usize) {
        self.moved.send_modify(|moved| moved.held += len);
    }

    pub(super) fn sent(&self, len: usize) {
        self.moved.send_modify(|moved| {
            moved.held = moved.held.saturating_sub(len);
            moved.sent = moved.sent.wrapping_add(1);
        });
    }

    /// The connection to the target is over: no more output will come.
    pub(super) fn target_gone(&self) {
        self.target_gone.cancel();
    }

    /// Waits until all output passed on so far was sent to the client.
    pub async fn all_sent(&self) {
        let _ = self
            .moved
            .subscribe()
            .wait_for(|moved| moved.held == 0)
            .await;
    }

    /// Waits until the target is gone and then no output was sent to the
    /// client for `limit`, counted anew each time some was.
    pub async fn stalled(&self, limit: Duration) {
        self.target_gone.cancelled().await;
        let mut moved = self.moved.subscribe();
        loop {
            let sent = moved.borrow_and_update().sent;
            let more = moved.wait_for(|moved| moved.sent != sent);
            if !matches!(tokio::time::timeout(limit, more).await, Ok(Ok(_))) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;

    /// The wait starts once the target is gone, and anew with each piece of
    /// output the client takes; output that only waits does not prolong it.
    #[tokio::test(start_paused = true)]
    async fn the_limit_restarts_with_every_piece_sent() {
        const LIMIT: Duration = Duration::from_secs(10);
        let progress = OutputProgress::default();
        let early = tokio::time::timeout(LIMIT * 100, progress.stalled(LIMIT)).await;
        assert!(early.is_err(), "the target is still there");

        progress.hold(5);
        progress.target_gone();
        let start = Instant::now();
        let client = async {
            for _ in 0..5 {
                tokio::time::sleep(LIMIT * 9 / 10).await;
                progress.sent(1);
            }
            progress.all_sent().await;
            tokio::time::sleep(LIMIT / 2).await;
            progress.hold(1);
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = progress.stalled(LIMIT) => {}
            () = client => {}
        }
        assert_eq!(start.elapsed(), LIMIT * 9 / 10 * 5 + LIMIT);
    }
}
