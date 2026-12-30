//! The step-up window of an open, key-authenticated connection.
//!
//! `step_up_interval.ssh` is checked at sign-in, and again for as long as the
//! connection stays open: it closes when its key's window ends, when the
//! `exempt_users` grant it was admitted on no longer holds, or when neither
//! can be read for too long.

use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tracing::{info, warn};
use uuid::Uuid;
use warpgate_common::{StepUpIntervalConfig, UserId, WarpgateError};
use warpgate_core::auth::step_up::{
    AuthenticatedKey, ExemptCredentialChange, ExemptRevocation, StepUpWindow,
    exempt_grant_revocation, exemption_still_listed, get_pubkey_last_sso_at, step_up_window,
};

use super::ServerSession;

/// The step-up window is re-read at least this often (live config, fresh SSO),
/// and no sooner than the minimum, so a boundary never spins the loop.
const STEP_UP_RECHECK_MAX: Duration = Duration::from_secs(10);
const STEP_UP_RECHECK_MIN: Duration = Duration::from_millis(250);
/// Consecutive unreadable checks after which a connection is closed.
const STEP_UP_MAX_READ_FAILURES: u32 = 6;
/// Longest one step-up database read may take before it counts as an
/// unreadable check. Half of `STEP_UP_RECHECK_MAX`: far above a healthy
/// read, and short enough that the failures allowed before a close
/// (`STEP_UP_MAX_READ_FAILURES`) add up within about a minute.
const STEP_UP_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Run one step-up database read with `STEP_UP_READ_TIMEOUT` as its bound. A
/// read that does not finish in time is returned as an error, so it is counted
/// like any other unreadable check.
async fn bound_step_up_read<T>(
    username: &str,
    limit: Duration,
    read: impl std::future::Future<Output = Result<T, WarpgateError>>,
) -> Result<T, WarpgateError> {
    if let Ok(result) = tokio::time::timeout(limit, read).await {
        result
    } else {
        warn!(%username, timeout = ?limit, "The step-up database read timed out");
        Err(WarpgateError::DatabaseError(sea_orm::DbErr::Custom(
            "step-up database read timed out".into(),
        )))
    }
}

/// What a connection's step-up window is tracked by. Empty until a key sign-in
/// is accepted: other sign-ins are not time-limited here.
#[derive(Default)]
pub(super) struct StepUpTracker {
    /// The keys this connection authenticated with, set for every key login
    /// (step-up may be switched on while it is open). Each key's `last_sso_at`
    /// plus the live interval bounds the connection; it closes when any of them
    /// passes or is no longer in its row, and a key login with no recorded key
    /// counts as expired once step-up applies.
    pubkeys: Option<Vec<AuthenticatedKey>>,
    /// For each public key row a submission matched on the current auth state,
    /// the fingerprint of the key the client signed with. It is what
    /// `step_up_interval.exempt_users` is decided on, so a key row rewritten
    /// while the login is in progress cannot change which key was used.
    /// Dropped with the auth state.
    pub(super) authenticated_pubkeys: Vec<AuthenticatedKey>,
    /// Set when this connection was admitted through
    /// `step_up_interval.exempt_users`: who and what it was admitted for, so a
    /// config reload that no longer lists them, or the maximum lifetime, ends it.
    exempt: Option<ExemptGrant>,
    /// When to next evaluate the window; `None` when untracked.
    recheck_at: Option<Instant>,
    /// The earliest deadline seen at the last successful read, kept so a
    /// failing database cannot extend the connection past it.
    known_deadline: Option<OffsetDateTime>,
    /// Consecutive failed reads.
    read_failures: u32,
}

impl StepUpTracker {
    /// Track a key sign-in by the SSO stamps of the keys the client presented
    /// for the rows it matched.
    pub(super) fn track_keys(&mut self, matched_pubkey_ids: &[Uuid]) {
        let recorded = presented_keys_recorded(matched_pubkey_ids, &self.authenticated_pubkeys);
        self.pubkeys = Some(if recorded {
            self.authenticated_pubkeys.clone()
        } else {
            vec![]
        });
        self.recheck_at = Some(Instant::now());
    }

    /// Track a sign-in admitted through `exempt_users`. It has no SSO stamp to
    /// expire against, so its grant is what gets checked.
    pub(super) fn track_exemption(&mut self, grant: ExemptGrant) {
        self.exempt = Some(grant);
        self.recheck_at = Some(Instant::now() + STEP_UP_RECHECK_MIN);
    }

    /// How long until the next look is due; `None` when untracked.
    pub(super) fn recheck_in(&self) -> Option<Duration> {
        self.recheck_at
            .map(|at| at.saturating_duration_since(Instant::now()))
    }
}

/// What a connection admitted through `step_up_interval.exempt_users` was
/// admitted for.
#[derive(Debug, Clone)]
pub(super) struct ExemptGrant {
    pub(super) username: String,
    pub(super) user_id: UserId,
    /// The public key rows the sign-in matched.
    pub(super) pubkey_ids: Vec<Uuid>,
    /// Their fingerprints when the grant was made.
    pub(super) fingerprints: Vec<String>,
    pub(super) target: String,
    pub(super) granted_at: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum ExemptVerdict {
    /// Still covered; look again after this long.
    Keep(Duration),
    NoLongerListed,
    MaxLifetime,
    /// The database no longer matches what the grant was made on.
    CredentialsChanged(ExemptCredentialChange),
}

fn exempt_verdict(
    grant: &ExemptGrant,
    step_up: Option<&StepUpIntervalConfig>,
    elapsed: Duration,
) -> ExemptVerdict {
    if !exemption_still_listed(step_up, &grant.username, &grant.fingerprints, &grant.target) {
        return ExemptVerdict::NoLongerListed;
    }
    let max = step_up.map_or(Duration::ZERO, |s| s.exempt_max_session);
    if elapsed >= max {
        return ExemptVerdict::MaxLifetime;
    }
    ExemptVerdict::Keep((max - elapsed).clamp(STEP_UP_RECHECK_MIN, STEP_UP_RECHECK_MAX))
}

/// One look at a connection admitted through `exempt_users`: the live config
/// and the lifetime first, then, when those still cover it, the database (a
/// deleted or replaced key, or a new SSO or password credential, ends it as
/// it would end a normal connection). A database error is returned, never
/// read as "still covered".
async fn exempt_recheck(
    grant: &ExemptGrant,
    step_up: Option<&StepUpIntervalConfig>,
    db: &sea_orm::DatabaseConnection,
    elapsed: Duration,
) -> Result<ExemptVerdict, WarpgateError> {
    exempt_recheck_bounded(grant, step_up, db, elapsed, STEP_UP_READ_TIMEOUT).await
}

/// `exempt_recheck` with the bound on its database read given.
async fn exempt_recheck_bounded(
    grant: &ExemptGrant,
    step_up: Option<&StepUpIntervalConfig>,
    db: &sea_orm::DatabaseConnection,
    elapsed: Duration,
    limit: Duration,
) -> Result<ExemptVerdict, WarpgateError> {
    let verdict = exempt_verdict(grant, step_up, elapsed);
    if !matches!(verdict, ExemptVerdict::Keep(_)) {
        return Ok(verdict);
    }
    Ok(
        match bound_step_up_read(
            &grant.username,
            limit,
            exempt_grant_revocation(
                db,
                step_up,
                grant.user_id,
                &grant.pubkey_ids,
                &grant.fingerprints,
                &grant.target,
            ),
        )
        .await?
        {
            Some(ExemptRevocation::NoLongerListed | ExemptRevocation::UserDeleted) => {
                ExemptVerdict::NoLongerListed
            }
            Some(ExemptRevocation::Credentials(change)) => {
                ExemptVerdict::CredentialsChanged(change)
            }
            None => verdict,
        },
    )
}

/// What one tick of the exempt recheck does to the connection.
#[derive(Debug, PartialEq, Eq)]
enum ExemptTick {
    /// Keep it and look again after `next`. `failures` is the count of
    /// consecutive unreadable checks to carry into the next tick.
    Keep { next: Duration, failures: u32 },
    /// End it, for this reason.
    Close { why: &'static str, failures: u32 },
}

impl ExemptTick {
    const fn failures(&self) -> u32 {
        match self {
            Self::Keep { failures, .. } | Self::Close { failures, .. } => *failures,
        }
    }
}

/// The decision `enforce_step_up_window` takes on each tick for a connection
/// admitted through `exempt_users`, given what the recheck returned and the
/// count of consecutive unreadable checks so far.
///
/// A revocation closes at once. A check that could not read the database
/// never keeps the connection on its own account and never clears the count:
/// it adds one, and the connection closes with the last failure it is
/// allowed. Only a complete read that still covers the connection resets the
/// count to zero.
fn exempt_tick(
    result: &Result<ExemptVerdict, WarpgateError>,
    failures: u32,
    known_deadline: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> ExemptTick {
    let close = |why| ExemptTick::Close { why, failures };
    match result {
        Ok(ExemptVerdict::Keep(next)) => ExemptTick::Keep {
            next: *next,
            failures: 0,
        },
        Ok(ExemptVerdict::NoLongerListed) => close("no longer listed in the config"),
        Ok(ExemptVerdict::MaxLifetime) => close("maximum lifetime reached"),
        Ok(ExemptVerdict::CredentialsChanged(change)) => close(change.reason()),
        Err(_) => {
            let failures = failures.saturating_add(1);
            if read_failure_closes(failures, known_deadline, now) {
                ExemptTick::Close {
                    why: "the exemption could not be verified",
                    failures,
                }
            } else {
                ExemptTick::Keep {
                    next: STEP_UP_RECHECK_MAX,
                    failures,
                }
            }
        }
    }
}

/// Whether one more unreadable check ends a connection: it has no known
/// deadline left, or this was the last failure it is allowed.
fn read_failure_closes(
    failures: u32,
    known_deadline: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> bool {
    known_deadline.is_some_and(|d| now > d) || failures >= STEP_UP_MAX_READ_FAILURES
}

/// Whether the sign-in recorded the key the client presented for every key
/// row it matched. `exempt_users` and the SSO stamps are decided on those
/// recorded fingerprints, so a key sign-in without one for a matched row is
/// never exempt and never fresh.
pub(super) fn presented_keys_recorded(
    matched_pubkey_ids: &[Uuid],
    authenticated: &[AuthenticatedKey],
) -> bool {
    !matched_pubkey_ids.is_empty()
        && matched_pubkey_ids.iter().all(|row_id| {
            authenticated
                .iter()
                .any(|key| key.row_id == *row_id && !key.fingerprint.is_empty())
        })
}

impl ServerSession {
    /// Evaluate this connection's step-up window against the live config and
    /// the key's current `last_sso_at`, and schedule the next look. Returns
    /// `true` when the window has passed and the connection was closed.
    pub(super) async fn enforce_step_up_window(&mut self) -> bool {
        if let Some(grant) = self.step_up.exempt.clone() {
            let step_up = {
                let cfg = self.services.config.lock().await;
                cfg.store.step_up_interval.clone()
            };
            let result = exempt_recheck(
                &grant,
                step_up.as_ref(),
                &self.services.db,
                grant.granted_at.elapsed(),
            )
            .await;
            let tick = exempt_tick(
                &result,
                self.step_up.read_failures,
                self.step_up.known_deadline,
                OffsetDateTime::now_utc(),
            );
            if let Err(error) = &result {
                warn!(
                    %error,
                    failures = tick.failures(),
                    "Could not read the step-up state"
                );
            }
            self.step_up.read_failures = tick.failures();
            return match tick {
                ExemptTick::Keep { next, .. } => {
                    self.step_up.recheck_at = Some(Instant::now() + next);
                    false
                }
                ExemptTick::Close { why, .. } => {
                    self.close_for_exemption(&grant, why).await;
                    true
                }
            };
        }
        let Some(pubkeys) = self.step_up.pubkeys.clone() else {
            self.step_up.recheck_at = None;
            return false;
        };
        let interval = {
            let cfg = self.services.config.lock().await;
            cfg.store.step_up_interval.as_ref().and_then(|s| s.ssh)
        };
        let now = OffsetDateTime::now_utc();
        let username = self
            .user_info
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |u| u.username.clone());
        let mut window = StepUpWindow::NotApplicable;
        if interval.is_some() {
            // A key login with no recorded key cannot show a fresh SSO.
            window = if pubkeys.is_empty() {
                StepUpWindow::Expired
            } else {
                StepUpWindow::Remaining(Duration::MAX)
            };
            for key in &pubkeys {
                let last = match bound_step_up_read(
                    &username,
                    STEP_UP_READ_TIMEOUT,
                    get_pubkey_last_sso_at(&self.services.db, key),
                )
                .await
                {
                    Ok(last) => last,
                    Err(error) => {
                        return self.step_up_read_failed(&error, now).await;
                    }
                };
                window = match (window, step_up_window(last, interval, now)) {
                    (StepUpWindow::Expired, _) | (_, StepUpWindow::Expired) => {
                        StepUpWindow::Expired
                    }
                    (StepUpWindow::Remaining(a), StepUpWindow::Remaining(b)) => {
                        StepUpWindow::Remaining(a.min(b))
                    }
                    (_, other) => other,
                };
            }
        }
        self.step_up.read_failures = 0;
        match window {
            StepUpWindow::Expired => {
                self.close_for_step_up("step-up window expired").await;
                true
            }
            StepUpWindow::NotApplicable => {
                // Step-up is currently off: keep looking at the config, since
                // it may be switched on while the connection is open.
                self.step_up.known_deadline = None;
                self.step_up.recheck_at = Some(Instant::now() + STEP_UP_RECHECK_MAX);
                false
            }
            StepUpWindow::Remaining(left) => {
                self.step_up.known_deadline = time::Duration::try_from(left)
                    .ok()
                    .and_then(|left| now.checked_add(left));
                // Capped so a config change or a fresh SSO is seen promptly.
                self.step_up.recheck_at =
                    Some(Instant::now() + left.clamp(STEP_UP_RECHECK_MIN, STEP_UP_RECHECK_MAX));
                false
            }
        }
    }

    /// A failed read of a key's `last_sso_at` stamp never extends a
    /// connection: it closes once the last known deadline passes, or after
    /// repeated failures, like the login gate that refuses when it cannot read
    /// the stamp. (A connection admitted through `exempt_users` is decided by
    /// `exempt_tick` instead.)
    async fn step_up_read_failed(&mut self, error: &WarpgateError, now: OffsetDateTime) -> bool {
        self.step_up.read_failures += 1;
        warn!(
            %error,
            failures = self.step_up.read_failures,
            "Could not read the step-up state"
        );
        if read_failure_closes(self.step_up.read_failures, self.step_up.known_deadline, now) {
            self.close_for_step_up("step-up window unverifiable").await;
            return true;
        }
        self.step_up.recheck_at = Some(Instant::now() + STEP_UP_RECHECK_MAX);
        false
    }

    async fn close_for_exemption(&mut self, grant: &ExemptGrant, why: &str) {
        let reason = "Session ended; reconnect to sign in again";
        info!(
            session = %self.id,
            username = %grant.username,
            key_fingerprint = %grant.fingerprints.join(","),
            target = %grant.target,
            reason = why,
            "Closing the connection admitted through step_up_interval.exempt_users"
        );
        let _ = self.emit_service_message(reason);
        self.disconnect_description = reason.to_owned();
        self.step_up.recheck_at = None;
        self.step_up.exempt = None;
        self.request_disconnect();
        self.disconnect_server().await;
    }

    async fn close_for_step_up(&mut self, why: &str) {
        let reason = "SSO step-up window expired; reconnect to sign in again";
        info!(
            session = %self.id,
            reason = why,
            "Closing the connection: its key's step-up window has passed"
        );
        let _ = self.emit_service_message(reason);
        self.disconnect_description = reason.to_owned();
        self.step_up.recheck_at = None;
        self.request_disconnect();
        self.disconnect_server().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(user: &str, fps: &[&str], target: &str) -> ExemptGrant {
        ExemptGrant {
            username: user.into(),
            user_id: UserId(Uuid::nil()),
            pubkey_ids: vec![],
            fingerprints: fps.iter().map(|f| (*f).to_owned()).collect(),
            target: target.into(),
            granted_at: Instant::now(),
        }
    }

    fn exempt_cfg(
        user: &str,
        keys: &[&str],
        targets: Option<&[&str]>,
        max: Duration,
    ) -> StepUpIntervalConfig {
        StepUpIntervalConfig {
            exempt_users: vec![warpgate_common::StepUpExemptUser {
                user: user.into(),
                keys: keys.iter().map(|k| (*k).to_owned()).collect(),
                targets: targets.map(|t| t.iter().map(|t| (*t).to_owned()).collect()),
            }],
            exempt_max_session: max,
            ..Default::default()
        }
    }

    #[test]
    fn an_exempt_connection_survives_a_reload_that_still_lists_it() {
        let g = grant("qa", &["SHA256:a"], "staging");
        let cfg = exempt_cfg(
            "qa",
            &["SHA256:a", "SHA256:b"],
            Some(&["staging", "x"]),
            Duration::from_secs(3600),
        );
        assert!(matches!(
            exempt_verdict(&g, Some(&cfg), Duration::from_secs(5)),
            ExemptVerdict::Keep(_)
        ));
    }

    #[test]
    fn a_reload_that_drops_the_user_key_or_target_ends_an_exempt_connection() {
        let g = grant("qa", &["SHA256:a"], "staging");
        let max = Duration::from_secs(3600);
        let gone = ExemptVerdict::NoLongerListed;
        let none = StepUpIntervalConfig::default();
        assert_eq!(exempt_verdict(&g, Some(&none), Duration::ZERO), gone);
        assert_eq!(exempt_verdict(&g, None, Duration::ZERO), gone);
        let other_user = exempt_cfg("qa2", &["SHA256:a"], None, max);
        assert_eq!(exempt_verdict(&g, Some(&other_user), Duration::ZERO), gone);
        let other_key = exempt_cfg("qa", &["SHA256:b"], None, max);
        assert_eq!(exempt_verdict(&g, Some(&other_key), Duration::ZERO), gone);
        let other_target = exempt_cfg("qa", &["SHA256:a"], Some(&["prod"]), max);
        assert_eq!(
            exempt_verdict(&g, Some(&other_target), Duration::ZERO),
            gone
        );
    }

    #[test]
    fn an_exempt_connection_ends_at_the_maximum_lifetime() {
        let g = grant("qa", &["SHA256:a"], "staging");
        let cfg = exempt_cfg("qa", &["SHA256:a"], None, Duration::from_secs(60));
        assert!(matches!(
            exempt_verdict(&g, Some(&cfg), Duration::from_secs(59)),
            ExemptVerdict::Keep(_)
        ));
        assert_eq!(
            exempt_verdict(&g, Some(&cfg), Duration::from_secs(60)),
            ExemptVerdict::MaxLifetime
        );
        // A shortened limit applies to a connection that is already open.
        let shorter = exempt_cfg("qa", &["SHA256:a"], None, Duration::from_secs(10));
        assert_eq!(
            exempt_verdict(&g, Some(&shorter), Duration::from_secs(30)),
            ExemptVerdict::MaxLifetime
        );
    }

    fn unreadable() -> Result<ExemptVerdict, warpgate_common::WarpgateError> {
        Err(warpgate_common::WarpgateError::DatabaseError(
            sea_orm::DbErr::Custom("database unavailable".into()),
        ))
    }

    fn tick_at(
        result: &Result<ExemptVerdict, warpgate_common::WarpgateError>,
        failures: u32,
    ) -> ExemptTick {
        exempt_tick(result, failures, None, time::OffsetDateTime::now_utc())
    }

    /// Run `enforce_step_up_window`'s per-tick step over a list of results,
    /// threading the failure count the way the session does, and return what
    /// each tick decided.
    fn run_ticks(
        results: &[Result<ExemptVerdict, warpgate_common::WarpgateError>],
    ) -> Vec<ExemptTick> {
        let mut failures = 0;
        let mut decided = Vec::new();
        for result in results {
            let tick = tick_at(result, failures);
            failures = tick.failures();
            let closed = matches!(tick, ExemptTick::Close { .. });
            decided.push(tick);
            if closed {
                break;
            }
        }
        decided
    }

    fn keep_after_error(failures: u32) -> ExemptTick {
        ExemptTick::Keep {
            next: STEP_UP_RECHECK_MAX,
            failures,
        }
    }

    const COULD_NOT_VERIFY: &str = "the exemption could not be verified";

    /// Unreadable checks 1 to 5 keep the connection and the 6th closes it. If
    /// the error branch kept it for good, or cleared the count, a database
    /// that stays down would leave a revoked connection open.
    #[test]
    fn unreadable_checks_one_to_five_keep_the_connection_and_the_sixth_closes() {
        let results: Vec<_> = (0..10).map(|_| unreadable()).collect();
        assert_eq!(
            run_ticks(&results),
            vec![
                keep_after_error(1),
                keep_after_error(2),
                keep_after_error(3),
                keep_after_error(4),
                keep_after_error(5),
                ExemptTick::Close {
                    why: COULD_NOT_VERIFY,
                    failures: 6
                },
            ]
        );
    }

    /// An unreadable check always adds to the count, from any count, and the
    /// connection it keeps is looked at again within the recheck cap.
    #[test]
    fn an_unreadable_check_never_resets_the_count() {
        for failures in 0..STEP_UP_MAX_READ_FAILURES - 1 {
            match tick_at(&unreadable(), failures) {
                ExemptTick::Keep { next, failures: f } => {
                    assert_eq!(f, failures + 1);
                    assert!(next <= STEP_UP_RECHECK_MAX);
                }
                closed @ ExemptTick::Close { .. } => panic!("closed at {failures}: {closed:?}"),
            }
        }
        assert_eq!(
            tick_at(&unreadable(), STEP_UP_MAX_READ_FAILURES - 1),
            ExemptTick::Close {
                why: COULD_NOT_VERIFY,
                failures: STEP_UP_MAX_READ_FAILURES
            }
        );
        // An error between complete reads is counted from where it stands.
        assert_eq!(tick_at(&unreadable(), 3), keep_after_error(4));
    }

    /// Only a complete read that still covers the connection clears the
    /// count: after five unreadable checks and one such read, five more
    /// unreadable checks are again survived.
    #[test]
    fn a_complete_read_resets_the_count() {
        let covered = Duration::from_secs(7);
        let mut results: Vec<_> = (0..5).map(|_| unreadable()).collect();
        results.push(Ok(ExemptVerdict::Keep(covered)));
        results.extend((0..6).map(|_| unreadable()));
        assert_eq!(
            run_ticks(&results),
            vec![
                keep_after_error(1),
                keep_after_error(2),
                keep_after_error(3),
                keep_after_error(4),
                keep_after_error(5),
                ExemptTick::Keep {
                    next: covered,
                    failures: 0
                },
                keep_after_error(1),
                keep_after_error(2),
                keep_after_error(3),
                keep_after_error(4),
                keep_after_error(5),
                ExemptTick::Close {
                    why: COULD_NOT_VERIFY,
                    failures: 6
                },
            ]
        );
    }

    fn revocations() -> [(ExemptVerdict, &'static str); 5] {
        use super::ExemptCredentialChange as Change;
        [
            (
                ExemptVerdict::NoLongerListed,
                "no longer listed in the config",
            ),
            (ExemptVerdict::MaxLifetime, "maximum lifetime reached"),
            (
                ExemptVerdict::CredentialsChanged(Change::KeyChanged),
                Change::KeyChanged.reason(),
            ),
            (
                ExemptVerdict::CredentialsChanged(Change::SsoCredentialAdded),
                Change::SsoCredentialAdded.reason(),
            ),
            (
                ExemptVerdict::CredentialsChanged(Change::PasswordCredentialAdded),
                Change::PasswordCredentialAdded.reason(),
            ),
        ]
    }

    /// A revocation closes on the tick it is seen, at any count.
    #[test]
    fn a_revocation_closes_at_once() {
        for failures in [0, 3, STEP_UP_MAX_READ_FAILURES - 1] {
            for (verdict, why) in revocations() {
                assert_eq!(
                    tick_at(&Ok(verdict), failures),
                    ExemptTick::Close { why, failures },
                    "count {failures}, {why}"
                );
            }
        }
    }

    /// A deadline already passed ends the connection at its first unreadable
    /// check, as for a normal connection.
    #[test]
    fn an_unreadable_check_after_the_known_deadline_closes_at_once() {
        let now = time::OffsetDateTime::now_utc();
        let past = Some(now - time::Duration::seconds(1));
        let ahead = Some(now + time::Duration::seconds(60));
        assert_eq!(
            exempt_tick(&unreadable(), 0, past, now),
            ExemptTick::Close {
                why: COULD_NOT_VERIFY,
                failures: 1
            }
        );
        assert_eq!(
            exempt_tick(&unreadable(), 0, ahead, now),
            keep_after_error(1)
        );
    }

    mod exempt_recheck_against_the_database {
        use sea_orm::{
            ActiveModelTrait, ColumnTrait, ConnectionTrait, Database, DatabaseConnection,
            EntityTrait, QueryFilter, Set,
        };
        use warpgate_db_entities as entities;
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };
        use warpgate_db_migrations::migrate_database;

        use super::*;

        const KEY_A: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPu/YbG0OTn/9QBTFDjJBQQhHk5XIRPXKYWNHm21np1q";
        const FP_A: &str = "SHA256:dCsd+OZuerpGdJl7d6JN1z8Qe4jKnWrhUHtPhQ2Ghtg";
        const KEY_B: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINlugWu1+DBB3PR2myFjhALc5Jug2vLAzEBjnb0SUe9o";

        const MAX: Duration = Duration::from_secs(3600);

        struct Admitted {
            db: DatabaseConnection,
            user_id: UserId,
            key_id: Uuid,
            grant: ExemptGrant,
            cfg: StepUpIntervalConfig,
        }

        /// A service user with one listed key, admitted the way the login does.
        async fn admitted() -> Admitted {
            set_config_migration_values(ConfigMigrationValues::default());
            let db = Database::connect("sqlite::memory:").await.unwrap();
            migrate_database(&db).await.unwrap();
            let user_id = UserId(Uuid::new_v4());
            let username = format!("qa-{user_id}");
            entities::User::ActiveModel {
                id: Set(user_id),
                username: Set(username.clone()),
                description: Set(String::new()),
                credential_policy: Set(sea_orm::JsonValue::Object(Default::default())),
                rate_limit_bytes_per_second: Set(None),
                ldap_server_id: Set(None),
                ldap_object_uuid: Set(None),
                provider: Set(None),
                creator_user_id: Set(None),
                allowed_ip_ranges: Set(sea_orm::JsonValue::Null),
            }
            .insert(&db)
            .await
            .unwrap();
            let key_id = add_key(&db, user_id, KEY_A).await;
            Admitted {
                grant: ExemptGrant {
                    username: username.clone(),
                    user_id,
                    pubkey_ids: vec![key_id],
                    fingerprints: vec![FP_A.to_owned()],
                    target: "staging".into(),
                    granted_at: Instant::now(),
                },
                cfg: exempt_cfg(&username, &[FP_A], None, MAX),
                db,
                user_id,
                key_id,
            }
        }

        async fn add_key(db: &DatabaseConnection, user_id: UserId, openssh: &str) -> Uuid {
            let id = Uuid::new_v4();
            entities::PublicKeyCredential::ActiveModel {
                id: Set(id),
                user_id: Set(user_id),
                label: Set("test".into()),
                date_added: Set(None),
                last_used: Set(None),
                last_sso_at: Set(None),
                openssh_public_key: Set(openssh.into()),
            }
            .insert(db)
            .await
            .unwrap();
            id
        }

        async fn recheck(a: &Admitted) -> Result<ExemptVerdict, warpgate_common::WarpgateError> {
            exempt_recheck(&a.grant, Some(&a.cfg), &a.db, Duration::from_secs(5)).await
        }

        fn closes(change: ExemptCredentialChange) -> Result<ExemptVerdict, ()> {
            Ok(ExemptVerdict::CredentialsChanged(change))
        }

        #[tokio::test]
        async fn a_connection_that_is_still_covered_survives() {
            let a = admitted().await;
            assert!(matches!(recheck(&a).await, Ok(ExemptVerdict::Keep(_))));
            // Another key added to the user later is not this connection's key.
            add_key(&a.db, a.user_id, KEY_B).await;
            assert!(matches!(recheck(&a).await, Ok(ExemptVerdict::Keep(_))));
        }

        #[tokio::test]
        async fn deleting_the_key_row_ends_the_connection() {
            let a = admitted().await;
            entities::PublicKeyCredential::Entity::delete_by_id(a.key_id)
                .exec(&a.db)
                .await
                .unwrap();
            assert_eq!(
                recheck(&a).await.map_err(|_| ()),
                closes(ExemptCredentialChange::KeyChanged)
            );
        }

        #[tokio::test]
        async fn replacing_the_key_ends_the_connection() {
            // The admin endpoints rewrite a key row in place, keeping its id.
            let a = admitted().await;
            entities::PublicKeyCredential::Entity::update_many()
                .set(entities::PublicKeyCredential::ActiveModel {
                    openssh_public_key: Set(KEY_B.into()),
                    ..Default::default()
                })
                .filter(entities::PublicKeyCredential::Column::Id.eq(a.key_id))
                .exec(&a.db)
                .await
                .unwrap();
            assert_eq!(
                recheck(&a).await.map_err(|_| ()),
                closes(ExemptCredentialChange::KeyChanged)
            );
        }

        #[tokio::test]
        async fn replacing_the_row_with_a_new_one_ends_the_connection() {
            let a = admitted().await;
            entities::PublicKeyCredential::Entity::delete_by_id(a.key_id)
                .exec(&a.db)
                .await
                .unwrap();
            add_key(&a.db, a.user_id, KEY_A).await;
            assert_eq!(
                recheck(&a).await.map_err(|_| ()),
                closes(ExemptCredentialChange::KeyChanged),
                "the grant is for the row the sign-in matched"
            );
        }

        #[tokio::test]
        async fn a_new_password_credential_ends_the_connection() {
            let a = admitted().await;
            entities::PasswordCredential::ActiveModel {
                id: Set(Uuid::new_v4()),
                user_id: Set(a.user_id),
                argon_hash: Set("not-a-real-hash".into()),
            }
            .insert(&a.db)
            .await
            .unwrap();
            assert_eq!(
                recheck(&a).await.map_err(|_| ()),
                closes(ExemptCredentialChange::PasswordCredentialAdded)
            );
        }

        #[tokio::test]
        async fn a_new_sso_credential_ends_the_connection() {
            let a = admitted().await;
            entities::SsoCredential::ActiveModel {
                id: Set(Uuid::new_v4()),
                user_id: Set(a.user_id),
                provider: Set(None),
                email: Set(Some("qa@example.com".into())),
                subject: Set(None),
            }
            .insert(&a.db)
            .await
            .unwrap();
            assert_eq!(
                recheck(&a).await.map_err(|_| ()),
                closes(ExemptCredentialChange::SsoCredentialAdded)
            );
        }

        #[tokio::test]
        async fn a_config_that_stops_listing_the_user_ends_it_without_the_database() {
            let a = admitted().await;
            a.db.execute_unprepared("DROP TABLE credentials_sso")
                .await
                .unwrap();
            let none = exempt_cfg("someone-else", &[FP_A], None, MAX);
            let got = exempt_recheck(&a.grant, Some(&none), &a.db, Duration::ZERO).await;
            assert!(matches!(got, Ok(ExemptVerdict::NoLongerListed)), "{got:?}");
        }

        #[tokio::test]
        async fn a_database_error_is_an_error_and_repeated_ones_end_the_connection() {
            let a = admitted().await;
            a.db.execute_unprepared("DROP TABLE credentials_sso")
                .await
                .unwrap();
            // Never read as "still covered" ...
            assert!(recheck(&a).await.is_err());

            // ... and the session counts it like an unreadable step-up stamp:
            // the connection has no known deadline, so it ends with the last
            // failure it is allowed.
            let now = time::OffsetDateTime::now_utc();
            for failures in 1..STEP_UP_MAX_READ_FAILURES {
                assert!(!read_failure_closes(failures, None, now), "{failures}");
            }
            assert!(read_failure_closes(STEP_UP_MAX_READ_FAILURES, None, now));
            // A deadline already passed ends it at the first failure.
            let past = now - time::Duration::seconds(1);
            assert!(read_failure_closes(1, Some(past), now));
            assert!(!read_failure_closes(
                1,
                Some(now + time::Duration::seconds(60)),
                now
            ));
        }

        /// The recheck result feeds `exempt_tick` the way
        /// `enforce_step_up_window` does, threading the count through ticks.
        fn tick(
            result: &Result<ExemptVerdict, warpgate_common::WarpgateError>,
            failures: u32,
        ) -> ExemptTick {
            exempt_tick(result, failures, None, time::OffsetDateTime::now_utc())
        }

        #[tokio::test]
        async fn a_failing_database_ends_the_connection_on_the_sixth_tick() {
            let a = admitted().await;
            a.db.execute_unprepared("DROP TABLE credentials_sso")
                .await
                .unwrap();

            let mut failures = 0;
            for n in 1..=STEP_UP_MAX_READ_FAILURES {
                let result = recheck(&a).await;
                assert!(result.is_err(), "tick {n} must not read as covered");
                match tick(&result, failures) {
                    ExemptTick::Keep { failures: f, .. } => {
                        assert!(n < STEP_UP_MAX_READ_FAILURES, "tick {n} must close");
                        failures = f;
                    }
                    ExemptTick::Close { why, failures: f } => {
                        assert_eq!(n, STEP_UP_MAX_READ_FAILURES, "closed early at tick {n}");
                        assert_eq!(why, "the exemption could not be verified");
                        failures = f;
                    }
                }
                assert_eq!(failures, n);
            }
        }

        /// A read that never returns (the only pooled connection is held
        /// elsewhere) counts as an unreadable check within the bound, so the
        /// connection closes after the allowed number of them.
        #[tokio::test]
        async fn a_hung_database_read_counts_as_a_failure_within_the_bound() {
            use sea_orm::TransactionTrait;

            let a = admitted().await;
            let _held = a.db.begin().await.unwrap();
            // Pause only now: setting the database up needs real time.
            tokio::time::pause();

            let mut failures = 0;
            for n in 1..=STEP_UP_MAX_READ_FAILURES {
                let started = tokio::time::Instant::now();
                let result =
                    exempt_recheck(&a.grant, Some(&a.cfg), &a.db, Duration::from_secs(5)).await;
                assert!(
                    result.is_err(),
                    "tick {n}: a hung read must not read as covered"
                );
                assert!(
                    started.elapsed() <= STEP_UP_READ_TIMEOUT + Duration::from_millis(100),
                    "tick {n} took {:?}",
                    started.elapsed()
                );
                match tick(&result, failures) {
                    ExemptTick::Keep { failures: f, .. } => {
                        assert!(n < STEP_UP_MAX_READ_FAILURES, "tick {n} must close");
                        failures = f;
                    }
                    ExemptTick::Close { why, failures: f } => {
                        assert_eq!(n, STEP_UP_MAX_READ_FAILURES);
                        assert_eq!(why, "the exemption could not be verified");
                        failures = f;
                    }
                }
                assert_eq!(failures, n);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn bound_step_up_read_gives_up_on_a_read_that_never_finishes() {
            let started = tokio::time::Instant::now();
            let result: Result<(), _> = bound_step_up_read(
                "someone",
                STEP_UP_READ_TIMEOUT,
                std::future::pending::<Result<(), warpgate_common::WarpgateError>>(),
            )
            .await;
            assert!(result.is_err());
            assert_eq!(started.elapsed(), STEP_UP_READ_TIMEOUT);

            let ok = bound_step_up_read("someone", STEP_UP_READ_TIMEOUT, async { Ok(7) }).await;
            assert_eq!(ok.unwrap(), 7);
        }

        #[tokio::test]
        async fn a_complete_read_resets_the_count_and_a_database_revocation_closes_at_once() {
            let a = admitted().await;

            // Five unreadable ticks' worth of count, then a complete read that
            // still covers the connection.
            let result = recheck(&a).await;
            let Ok(ExemptVerdict::Keep(next)) = &result else {
                panic!("expected a covered connection, got {result:?}");
            };
            assert_eq!(
                tick(&result, STEP_UP_MAX_READ_FAILURES - 1),
                ExemptTick::Keep {
                    next: *next,
                    failures: 0
                }
            );

            // The key replaced in the database closes the connection on that
            // tick, with no failures needed.
            entities::PublicKeyCredential::Entity::update_many()
                .set(entities::PublicKeyCredential::ActiveModel {
                    openssh_public_key: Set(KEY_B.into()),
                    ..Default::default()
                })
                .filter(entities::PublicKeyCredential::Column::Id.eq(a.key_id))
                .exec(&a.db)
                .await
                .unwrap();
            let result = recheck(&a).await;
            assert_eq!(
                tick(&result, 0),
                ExemptTick::Close {
                    why: ExemptCredentialChange::KeyChanged.reason(),
                    failures: 0
                }
            );
        }
    }

    fn key(row_id: Uuid, fingerprint: &str) -> AuthenticatedKey {
        AuthenticatedKey {
            row_id,
            fingerprint: fingerprint.to_owned(),
        }
    }

    /// The window of an open connection is read by the presented keys.
    #[test]
    fn an_open_connection_is_tracked_by_the_keys_it_presented() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut tracker = super::StepUpTracker::default();
        tracker.authenticated_pubkeys.push(key(a, "SHA256:a"));

        tracker.track_keys(&[a]);
        assert_eq!(tracker.pubkeys, Some(vec![key(a, "SHA256:a")]));

        // A matched row without a presented key: none, which counts as expired.
        tracker.track_keys(&[a, b]);
        assert_eq!(tracker.pubkeys, Some(vec![]));
    }

    /// A key sign-in that recorded no presented key for a matched row never
    /// reaches the exemption, so step-up applies to it.
    #[test]
    fn a_key_sign_in_without_a_recorded_fingerprint_is_not_considered_for_the_exemption() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));

        assert!(presented_keys_recorded(&[a], &[key(a, "SHA256:a")]));
        assert!(presented_keys_recorded(
            &[a, b],
            &[key(b, "SHA256:b"), key(a, "SHA256:a")]
        ));

        // Nothing recorded at all.
        assert!(!presented_keys_recorded(&[a], &[]));
        // Recorded for another row only.
        assert!(!presented_keys_recorded(&[a], &[key(b, "SHA256:b")]));
        // One of two matched rows has none.
        assert!(!presented_keys_recorded(&[a, b], &[key(a, "SHA256:a")]));
        // A blank fingerprint is no fingerprint.
        assert!(!presented_keys_recorded(&[a], &[key(a, "")]));
        // No matched row to record a key for.
        assert!(!presented_keys_recorded(&[], &[key(a, "SHA256:a")]));
        assert!(!presented_keys_recorded(&[], &[]));
    }
}
