use std::sync::Arc;
use std::time::SystemTime;

/// HTTP session remains "in use" for as long as the guard is held
///
/// Used for websockets
/// One strong Arc is provided as Data<> to every request that belongs to a session
#[derive(Clone)]
pub struct SessionKeepalive {
    token: Arc<()>,
    ends_at: Option<SystemTime>,
}

impl SessionKeepalive {
    pub const fn new(token: Arc<()>) -> Self {
        Self {
            token,
            ends_at: None,
        }
    }

    /// The same, for a browser session that ends at `ends_at` (a fixed time
    /// after its sign-in): a connection holding the guard must end then too.
    #[must_use]
    pub const fn ending_at(mut self, ends_at: Option<SystemTime>) -> Self {
        self.ends_at = ends_at;
        self
    }

    /// When the browser session ends, a fixed time after its sign-in.
    pub const fn ends_at(&self) -> Option<SystemTime> {
        self.ends_at
    }

    pub fn guard(&self) -> SessionKeepaliveGuard {
        SessionKeepaliveGuard {
            _token: self.token.clone(),
            ends_at: self.ends_at,
        }
    }
}

#[must_use]
pub struct SessionKeepaliveGuard {
    _token: Arc<()>, // only its liveness matters, never its contents
    ends_at: Option<SystemTime>,
}

impl SessionKeepaliveGuard {
    /// When the browser session this connection was opened from ends.
    pub const fn ends_at(&self) -> Option<SystemTime> {
        self.ends_at
    }

    /// Resolves when the browser session ends; never, for one with no end
    /// set. A long-lived connection races its work against this and closes
    /// when it resolves.
    pub async fn session_ended(&self) {
        session_ended_at(self.ends_at).await;
    }
}

/// Resolves at `ends_at` (at once if it has passed); never for `None`.
pub async fn session_ended_at(ends_at: Option<SystemTime>) {
    match ends_at {
        Some(ends_at) => {
            // Even a sleep of no time does not resolve at once.
            if let Ok(remaining) = ends_at.duration_since(SystemTime::now()) {
                tokio::time::sleep(remaining).await;
            }
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn a_guard_resolves_when_its_session_ends() {
        let past = SessionKeepalive::new(Arc::new(()))
            .ending_at(Some(SystemTime::now() - Duration::from_secs(1)))
            .guard();
        tokio::time::timeout(Duration::from_secs(1), past.session_ended())
            .await
            .expect("an ended session resolves at once");

        let soon = SessionKeepalive::new(Arc::new(()))
            .ending_at(Some(SystemTime::now() + Duration::from_millis(200)))
            .guard();
        tokio::time::timeout(Duration::from_secs(2), soon.session_ended())
            .await
            .expect("resolves at its end");

        let endless = SessionKeepalive::new(Arc::new(())).guard();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), endless.session_ended())
                .await
                .is_err()
        );
    }
}
