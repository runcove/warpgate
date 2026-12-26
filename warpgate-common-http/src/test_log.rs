//! Captures what the code under test writes to the log, for tests that assert
//! on log lines.

use std::fmt::Write;
use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Event, Metadata, Subscriber};

/// Every field of every event, as `name=value` pairs.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<String>>);

impl Captured {
    fn text(&self) -> String {
        self.0.lock().map(|out| out.clone()).unwrap_or_default()
    }
}

impl Visit for Captured {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if let Ok(mut out) = self.0.lock() {
            let _ = write!(out, "{}={:?} ", field.name(), value);
        }
    }
}

impl Subscriber for Captured {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        event.record(&mut self.clone());
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// Everything `f` logs on this thread.
///
/// `tracing` caches, per log call site, whether any subscriber wants its
/// events. While at most one scoped subscriber is alive, a thread that
/// reaches a call site for the first time computes that from its own default
/// subscriber alone, without a lock. Another test that reaches the same call
/// site with no subscriber, while this one installs its own, can therefore
/// leave the site cached as unwanted, and this subscriber then sees nothing
/// from it. So the cache is rebuilt once this subscriber is in place, and `f`
/// is run again, a bounded number of times, if a run still captured nothing.
/// A call site that does not log captures nothing on every run, so a caller's
/// positive control still fails for it.
pub fn logged(f: impl Fn()) -> String {
    for _ in 0..3 {
        let captured = Captured::default();
        tracing::subscriber::with_default(captured.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            f();
        });
        let out = captured.text();
        if !out.is_empty() {
            return out;
        }
    }
    String::new()
}

/// What this thread logs while the value is alive; see [`capture`].
pub struct Capture {
    captured: Captured,
    _guard: DefaultGuard,
}

impl Capture {
    pub fn text(&self) -> String {
        self.captured.text()
    }
}

/// As [`logged`], for async code that stays on this thread. The process needs a
/// global subscriber that wants every event, so that no call site is cached as
/// unwanted.
pub fn capture() -> Capture {
    let captured = Captured::default();
    Capture {
        _guard: tracing::subscriber::set_default(captured.clone()),
        captured,
    }
}
