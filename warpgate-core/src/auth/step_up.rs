//! Step-up SSO freshness helpers for per-credential periodic re-auth.
//!
//! Protocol handlers consult these helpers to decide whether a given
//! credential row must force an SSO / `WebUserApproval` step-up before
//! accepting the session. Freshness is evaluated per credential row so that
//! e.g. pubkey A on laptop 1 and pubkey B on laptop 2 hold independent clocks.
//!
//! Scope:
//! - SSH pubkey helpers (`get_pubkey_last_sso_at` /
//!   `update_pubkey_last_sso_at`) against `credentials_public_key`.
//! - HTTP sessions are stamped on the Poem session claim instead of a DB row
//!   (see `warpgate-protocol-http::step_up`).
use std::time::Duration;

use russh::keys::{HashAlg, PublicKey};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set};
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{StepUpExemptUser, StepUpIntervalConfig, UserId, WarpgateError};
use warpgate_db_entities as entities;

/// Decide whether a credential's last SSO handshake is still "fresh" for the
/// configured step-up interval.
///
/// - `None` -> never handshaked -> not fresh (forces step-up).
/// - `Some(ts)` within `interval` (inclusive at `now - interval`) -> fresh.
/// - `Some(ts)` older than `interval` -> not fresh.
///
/// `now` is taken as a parameter so callers (and tests) pin a reference
/// instant; callers in production pass `OffsetDateTime::now_utc()`.
#[must_use]
pub fn is_fresh(
    last_sso_at: Option<OffsetDateTime>,
    interval: Duration,
    now: OffsetDateTime,
) -> bool {
    let Some(last) = last_sso_at else {
        return false;
    };
    let Ok(interval_td) = time::Duration::try_from(interval) else {
        // Implausibly large Duration: treat the credential as stale so we
        // force a step-up rather than silently passing.
        return false;
    };
    now - last <= interval_td
}

/// The longest margin [`reauth_max_age`] leaves below the step-up interval.
const REAUTH_MARGIN_CAP: Duration = Duration::from_secs(3600);

/// The `max_age` an SSO start sends, and the age the SSO return accepts, for
/// an HTTP step-up `interval`: the interval less a margin of a quarter of it
/// in whole seconds (at most an hour), never below zero.
///
/// The margin keeps a login the provider accepts as recent from being stamped
/// so close to the interval that the step-up gate closes the session seconds
/// later. The start and the return both call this, so they cannot drift.
#[must_use]
pub fn reauth_max_age(interval: Duration) -> Duration {
    let margin = Duration::from_secs(interval.as_secs() / 4).min(REAUTH_MARGIN_CAP);
    interval.saturating_sub(margin)
}

/// Whether `stamp` is recent enough for an SSO return under HTTP step-up
/// `interval`: newer than `now` less [`reauth_max_age`]. `None` is never
/// recent enough.
#[must_use]
pub fn is_recent_enough(
    stamp: Option<OffsetDateTime>,
    interval: Duration,
    now: OffsetDateTime,
) -> bool {
    let Some(stamp) = stamp else {
        return false;
    };
    let Ok(max_age) = time::Duration::try_from(reauth_max_age(interval)) else {
        return false;
    };
    now - stamp < max_age
}

/// How far an identity provider's clock may differ from ours, in seconds,
/// before [`sso_stamp`] stops trusting a time it reports.
pub const SSO_STAMP_SKEW_SECS: i64 = 120;

/// The tighter allowance for a forced (`force=1`) return, in seconds, both
/// before the handshake began and ahead of our clock: [`sso_stamp`] accepts a
/// forced `auth_time` only within `[started_at - 30, now + 30]`.
pub const FORCED_SSO_SKEW_SECS: i64 = 30;

/// Decide what to write as the "last SSO" stamp after an SSO handshake returns.
///
/// The stamp records when the user last authenticated at the identity
/// provider, so it comes from the ID token's `auth_time`, never from our own
/// clock: an SSO session the provider merely resumed must not look fresh.
///
/// All times are unix seconds. `Some(x)` means write `x`; `None` means leave
/// the stamp as it is.
///
/// - `auth_time` absent -> `None`.
/// - Unforced: `auth_time` more than [`SSO_STAMP_SKEW_SECS`] ahead of `now` ->
///   `None`; otherwise the candidate is `auth_time` clamped to `now`.
/// - Forced (the handshake demanded a fresh login): `auth_time` outside
///   `[started_at - FORCED_SSO_SKEW_SECS, now + FORCED_SSO_SKEW_SECS]` ->
///   `None`; otherwise the candidate is exactly `auth_time`, never clamped, so
///   our own clock never stands in for the provider's.
///
/// The candidate is written only if it is later than `previous`, so a stamp
/// never moves backwards.
#[must_use]
pub const fn sso_stamp(
    auth_time: Option<i64>,
    started_at: i64,
    forced: bool,
    now: i64,
    previous: Option<i64>,
) -> Option<i64> {
    let Some(auth_time) = auth_time else {
        return None;
    };
    let candidate = if forced {
        if auth_time > now.saturating_add(FORCED_SSO_SKEW_SECS)
            || auth_time < started_at.saturating_sub(FORCED_SSO_SKEW_SECS)
        {
            return None;
        }
        auth_time
    } else {
        if auth_time > now.saturating_add(SSO_STAMP_SKEW_SECS) {
            return None;
        }
        if auth_time < now { auth_time } else { now }
    };
    match previous {
        Some(previous) if candidate <= previous => None,
        _ => Some(candidate),
    }
}

/// Where an open, key-authenticated connection stands against its step-up window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpWindow {
    /// Step-up is off for the protocol: the connection is not time-limited.
    NotApplicable,
    /// The window is still open for this long.
    Remaining(Duration),
    /// The window has passed (or the key was never stamped): close.
    Expired,
}

/// Evaluate an open connection's step-up window.
///
/// `interval` is the value read from the live config at evaluation time, so a
/// shorter interval closes sooner and a longer or removed one extends or
/// cancels. `last_sso_at` is re-read each time, so a fresh SSO for the key
/// extends the deadline. The boundary matches [`is_fresh`]: still open at
/// exactly `last_sso_at + interval`.
#[must_use]
pub fn step_up_window(
    last_sso_at: Option<OffsetDateTime>,
    interval: Option<Duration>,
    now: OffsetDateTime,
) -> StepUpWindow {
    let Some(interval) = interval else {
        return StepUpWindow::NotApplicable;
    };
    if !is_fresh(last_sso_at, interval, now) {
        return StepUpWindow::Expired;
    }
    // `is_fresh` was true, so `last_sso_at` is `Some` and the sum is in range.
    let Some(last) = last_sso_at else {
        return StepUpWindow::Expired;
    };
    let Ok(interval_td) = time::Duration::try_from(interval) else {
        return StepUpWindow::Expired;
    };
    // An unrepresentable deadline is so far off the window is effectively open;
    // report a day so the caller re-reads soon anyway.
    let Some(deadline) = last.checked_add(interval_td) else {
        return StepUpWindow::Remaining(Duration::from_secs(86_400));
    };
    Duration::try_from(deadline - now).map_or(StepUpWindow::Expired, StepUpWindow::Remaining)
}

/// Read when `key` last had an SSO sign-in: the `last_sso_at` of its row, as
/// long as the row still holds the key the client presented.
///
/// `Ok(None)` if the row was never stamped, is gone, or holds another key by
/// now: none of these is fresh.
pub async fn get_pubkey_last_sso_at(
    db: &DatabaseConnection,
    key: &AuthenticatedKey,
) -> Result<Option<OffsetDateTime>, WarpgateError> {
    Ok(row_of_presented_key(db, key)
        .await?
        .and_then(|row| row.last_sso_at))
}

/// Stamp `last_sso_at` on the row of `key`, as long as the row still holds the
/// key the client presented.
///
/// Forward-only: a stamp replaces an earlier or missing one and never an equal
/// or later one (an approval carries its web session's stamp, which can be
/// older than the key's own). Returns the number of rows affected. A row that
/// was deleted or given another key since the sign-in is left as it is, which
/// is logged and is not an error: the new key has to do its own SSO sign-in.
pub async fn update_pubkey_last_sso_at(
    db: &DatabaseConnection,
    key: &AuthenticatedKey,
    now: OffsetDateTime,
) -> Result<u64, WarpgateError> {
    let rows_affected = match row_of_presented_key(db, key).await? {
        Some(row) => stamp_unless_replaced(db, &row, now).await?,
        None => 0,
    };
    if rows_affected == 0 {
        tracing::debug!(
            pubkey_id = %key.row_id,
            "update_pubkey_last_sso_at: the row is gone, holds another key or is already as recent, no-op"
        );
    }
    Ok(rows_affected)
}

/// The row of `key`, if it exists and holds the key the client presented.
async fn row_of_presented_key(
    db: &DatabaseConnection,
    key: &AuthenticatedKey,
) -> Result<Option<entities::PublicKeyCredential::Model>, WarpgateError> {
    Ok(
        entities::PublicKeyCredential::Entity::find_by_id(key.row_id)
            .one(db)
            .await?
            .filter(|row| stored_key_fingerprint(row).as_deref() == Some(&key.fingerprint)),
    )
}

/// Move the stamp of `row` forward to `now`. The key as read is part of the
/// condition, so a key stored after `row` was read never gets the stamp.
async fn stamp_unless_replaced(
    db: &DatabaseConnection,
    row: &entities::PublicKeyCredential::Model,
    now: OffsetDateTime,
) -> Result<u64, WarpgateError> {
    use entities::PublicKeyCredential::Column;
    let result = entities::PublicKeyCredential::Entity::update_many()
        .set(entities::PublicKeyCredential::ActiveModel {
            last_sso_at: Set(Some(now)),
            ..Default::default()
        })
        .filter(Column::Id.eq(row.id))
        .filter(Column::OpensshPublicKey.eq(&row.openssh_public_key))
        .filter(
            sea_orm::Condition::any()
                .add(Column::LastSsoAt.is_null())
                .add(Column::LastSsoAt.lt(now)),
        )
        .exec(db)
        .await?;
    Ok(result.rows_affected)
}

/// Why a listed user's `exempt_users` entry did not apply to a sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpExemptionIgnored {
    HasSsoCredential,
    HasPasswordCredential,
    KeyNotListed,
    TargetNotListed,
    /// A key row no longer holds the key the client signed in with, or the
    /// sign-in has no key recorded for a row it matched.
    KeyChangedSinceSignIn,
}

impl StepUpExemptionIgnored {
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::HasSsoCredential => "the user has an SSO credential",
            Self::HasPasswordCredential => "the user has a password credential",
            Self::KeyNotListed => "the sign-in key is not one of the listed keys",
            Self::TargetNotListed => "the target is not one of the listed targets",
            Self::KeyChangedSinceSignIn => {
                "a stored key no longer matches the key the client signed in with"
            }
        }
    }
}

/// How `step_up_interval.exempt_users` applies to one SSH public-key sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUpExemption {
    /// The user is not listed.
    NotListed,
    /// The sign-in skips the step-up check. Holds the OpenSSH SHA256
    /// fingerprints of the key rows it matched, as read for this decision.
    Applies(Vec<String>),
    /// The user is listed but the entry does not cover this sign-in.
    Ignored(StepUpExemptionIgnored),
}

impl StepUpExemption {
    #[must_use]
    pub const fn applies(&self) -> bool {
        matches!(self, Self::Applies(_))
    }
}

/// A public key row a sign-in matched, with the OpenSSH SHA256 fingerprint of
/// the key the client presented for it. The fingerprint comes from the key the
/// client signed with, never from the database row, so a row rewritten while
/// the sign-in is in progress cannot change which key the exemption is
/// decided on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedKey {
    pub row_id: Uuid,
    pub fingerprint: String,
}

/// The OpenSSH SHA256 fingerprint (`SHA256:...`) of a public key in SSH wire
/// format, as `ssh-keygen -lf` prints it. `None` when the bytes are not a key.
#[must_use]
pub fn public_key_fingerprint(public_key_bytes: &[u8]) -> Option<String> {
    PublicKey::from_bytes(public_key_bytes)
        .ok()
        .map(|key| key.fingerprint(HashAlg::Sha256).to_string())
}

/// Decide whether an SSH public-key sign-in skips the step-up check because
/// of `step_up_interval.exempt_users`. It logs one warning when a listed
/// user's entry does not apply; the caller logs the sign-in that went through,
/// once it has been accepted.
///
/// An entry applies only if all of these hold:
/// - the username equals the entry's `user` exactly;
/// - the user has no SSO credential and no password credential (read from the
///   same tables the MFA checks in `Services` use);
/// - every key the client signed in with has an OpenSSH SHA256 fingerprint
///   listed in the entry's `keys`, so a key added to the user later is not
///   covered. That fingerprint is the one in `authenticated_keys`, taken from
///   the key the client presented; each matched row, read now, must still
///   hold exactly that key (a row rewritten mid-login does not carry its
///   successor's listing back to the key that signed in);
/// - the entry has no `targets`, or `target_name` is one of them. An empty
///   `target_name` (no target chosen yet) is not one of them.
///
/// A database error is returned, never read as an exemption.
pub async fn ssh_step_up_exemption(
    db: &DatabaseConnection,
    step_up: &StepUpIntervalConfig,
    user_id: UserId,
    username: &str,
    matched_pubkey_ids: &[Uuid],
    authenticated_keys: &[AuthenticatedKey],
    target_name: &str,
) -> Result<StepUpExemption, WarpgateError> {
    let entries: Vec<&StepUpExemptUser> = step_up.exempt_entries_for(username).collect();
    if entries.is_empty() {
        return Ok(StepUpExemption::NotListed);
    }

    match listed_user_outcome(
        db,
        &entries,
        user_id,
        matched_pubkey_ids,
        authenticated_keys,
        target_name,
    )
    .await?
    {
        Ok(fingerprints) => Ok(StepUpExemption::Applies(fingerprints)),
        Err(ignored) => {
            warn!(
                username = %username,
                "step-up exemption ignored: {}",
                ignored.reason()
            );
            Ok(StepUpExemption::Ignored(ignored))
        }
    }
}

/// The sign-in key fingerprints when the exemption applies, otherwise why not.
async fn listed_user_outcome(
    db: &DatabaseConnection,
    entries: &[&StepUpExemptUser],
    user_id: UserId,
    matched_pubkey_ids: &[Uuid],
    authenticated_keys: &[AuthenticatedKey],
    target_name: &str,
) -> Result<Result<Vec<String>, StepUpExemptionIgnored>, WarpgateError> {
    let (has_sso, has_password) = sso_and_password_credentials(db, user_id).await?;
    if has_sso {
        return Ok(Err(StepUpExemptionIgnored::HasSsoCredential));
    }
    if has_password {
        return Ok(Err(StepUpExemptionIgnored::HasPasswordCredential));
    }

    let Some(fingerprints) = matched_key_fingerprints(db, user_id, matched_pubkey_ids).await?
    else {
        return Ok(Err(StepUpExemptionIgnored::KeyNotListed));
    };
    // From here `fingerprints` (read from the rows) are the fingerprints of
    // the keys the client presented, so the listing below is decided on those.
    if !presented_keys_match_rows(matched_pubkey_ids, authenticated_keys, &fingerprints) {
        return Ok(Err(StepUpExemptionIgnored::KeyChangedSinceSignIn));
    }
    if !entries
        .iter()
        .any(|entry| entry_covers_keys(entry, &fingerprints))
    {
        return Ok(Err(StepUpExemptionIgnored::KeyNotListed));
    }
    if entries.iter().any(|entry| {
        entry_covers_keys(entry, &fingerprints) && entry_covers_target(entry, target_name)
    }) {
        Ok(Ok(fingerprints))
    } else {
        Ok(Err(StepUpExemptionIgnored::TargetNotListed))
    }
}

/// Whether each matched row, as read now, holds the key the client presented
/// for it: the row has at least one recorded presented key, and every one of
/// them has the fingerprint the row shows. `pubkey_ids` and `row_fingerprints`
/// are in the same order.
fn presented_keys_match_rows(
    pubkey_ids: &[Uuid],
    authenticated_keys: &[AuthenticatedKey],
    row_fingerprints: &[String],
) -> bool {
    pubkey_ids.len() == row_fingerprints.len()
        && pubkey_ids
            .iter()
            .zip(row_fingerprints)
            .all(|(row_id, row_fingerprint)| {
                let presented: Vec<&AuthenticatedKey> = authenticated_keys
                    .iter()
                    .filter(|key| key.row_id == *row_id)
                    .collect();
                !presented.is_empty()
                    && presented
                        .iter()
                        .all(|key| key.fingerprint == *row_fingerprint)
            })
}

/// Whether the user has an SSO credential and whether it has a password
/// credential (the two kinds that make an `exempt_users` entry not apply).
async fn sso_and_password_credentials(
    db: &DatabaseConnection,
    user_id: UserId,
) -> Result<(bool, bool), WarpgateError> {
    let has_sso = entities::SsoCredential::Entity::find()
        .filter(entities::SsoCredential::Column::UserId.eq(user_id))
        .one(db)
        .await?
        .is_some();
    let has_password = entities::PasswordCredential::Entity::find()
        .filter(entities::PasswordCredential::Column::UserId.eq(user_id))
        .one(db)
        .await?
        .is_some();
    Ok((has_sso, has_password))
}

/// What changed in the database under a connection admitted through
/// `exempt_users`, so that the grant it was admitted on no longer holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExemptCredentialChange {
    /// The user now has an SSO credential.
    SsoCredentialAdded,
    /// The user now has a password credential.
    PasswordCredentialAdded,
    /// A key the connection signed in with was deleted, replaced by another
    /// key, or no longer shows the fingerprint it was admitted with.
    KeyChanged,
}

impl ExemptCredentialChange {
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::SsoCredentialAdded => "the user gained an SSO credential",
            Self::PasswordCredentialAdded => "the user gained a password credential",
            Self::KeyChanged => "a key the connection signed in with was removed or replaced",
        }
    }
}

/// Re-read from the database what an exemption was granted on: the user has
/// still no SSO or password credential, and the public key rows the sign-in
/// matched still exist, still belong to the user and still show the
/// fingerprints the grant recorded.
///
/// `Ok(None)` means the grant still holds. A database error is returned and
/// is never read as "still holds".
pub async fn exempt_credential_change(
    db: &DatabaseConnection,
    user_id: UserId,
    pubkey_ids: &[Uuid],
    granted_fingerprints: &[String],
) -> Result<Option<ExemptCredentialChange>, WarpgateError> {
    let (has_sso, has_password) = sso_and_password_credentials(db, user_id).await?;
    if has_sso {
        return Ok(Some(ExemptCredentialChange::SsoCredentialAdded));
    }
    if has_password {
        return Ok(Some(ExemptCredentialChange::PasswordCredentialAdded));
    }
    let current = matched_key_fingerprints(db, user_id, pubkey_ids).await?;
    if grant_still_holds(current.as_deref(), granted_fingerprints) {
        Ok(None)
    } else {
        Ok(Some(ExemptCredentialChange::KeyChanged))
    }
}

/// Why the periodic database recheck of an exempt connection ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExemptRevocation {
    /// The user, as named in the database now, is no longer covered by an
    /// `exempt_users` entry (for instance after a rename).
    NoLongerListed,
    /// The user row is gone: a revocation, not a read failure.
    UserDeleted,
    Credentials(ExemptCredentialChange),
}

/// The one database read per tick for an exempt connection: the user's
/// CURRENT username (so a rename is seen) is checked against the live config,
/// then the credentials as in [`exempt_credential_change`]. A missing user row
/// is a revocation; a database error is returned as an error, never read as
/// "still holds". `step_up` must be the config as read on this same tick.
pub async fn exempt_grant_revocation(
    db: &DatabaseConnection,
    step_up: Option<&StepUpIntervalConfig>,
    user_id: UserId,
    pubkey_ids: &[Uuid],
    granted_fingerprints: &[String],
    target_name: &str,
) -> Result<Option<ExemptRevocation>, WarpgateError> {
    let Some(user) = entities::User::Entity::find_by_id(user_id).one(db).await? else {
        return Ok(Some(ExemptRevocation::UserDeleted));
    };
    let username = user.username;
    if !exemption_still_listed(step_up, &username, granted_fingerprints, target_name) {
        return Ok(Some(ExemptRevocation::NoLongerListed));
    }
    Ok(
        exempt_credential_change(db, user_id, pubkey_ids, granted_fingerprints)
            .await?
            .map(ExemptRevocation::Credentials),
    )
}

/// Whether the key rows, as read now (`current`), still show exactly the
/// fingerprints the grant recorded. A grant that recorded no fingerprint holds
/// nothing, so it never holds, even against an empty read.
fn grant_still_holds(current: Option<&[String]>, granted: &[String]) -> bool {
    !granted.is_empty() && current == Some(granted)
}

fn entry_covers_keys(entry: &StepUpExemptUser, fingerprints: &[String]) -> bool {
    fingerprints.iter().all(|fp| entry.keys.contains(fp))
}

fn entry_covers_target(entry: &StepUpExemptUser, target_name: &str) -> bool {
    entry
        .targets
        .as_ref()
        .is_none_or(|targets| targets.iter().any(|t| t == target_name))
}

/// Whether a connection admitted through `exempt_users` is still covered by
/// the live config: step-up is still configured for SSH, and an entry names
/// exactly this user, lists every key it signed in with and (when it has
/// `targets`) the target. Used to end such connections after a config reload.
#[must_use]
pub fn exemption_still_listed(
    step_up: Option<&StepUpIntervalConfig>,
    username: &str,
    fingerprints: &[String],
    target_name: &str,
) -> bool {
    let Some(step_up) = step_up else {
        return false;
    };
    !fingerprints.is_empty()
        && step_up.exempt_entries_for(username).any(|entry| {
            entry_covers_keys(entry, fingerprints) && entry_covers_target(entry, target_name)
        })
}

/// Log one warning for each `exempt_users` entry whose user has an SSO or
/// password credential (such an entry never applies). Meant to run once at
/// startup, when the database is available. A user that does not exist yet is
/// not reported.
pub async fn warn_exempt_users_with_credentials(
    db: &DatabaseConnection,
    step_up: &StepUpIntervalConfig,
) -> Result<usize, WarpgateError> {
    let mut warned = 0;
    let mut seen = std::collections::HashSet::new();
    for entry in &step_up.exempt_users {
        if !seen.insert(entry.user.as_str()) {
            continue;
        }
        // An entry names a user exactly, but the database may also return
        // accounts of nearly the same name (MySQL).
        let Some(user) = entities::User::Entity::find()
            .filter(entities::User::Column::Username.eq(entry.user.as_str()))
            .all(db)
            .await?
            .into_iter()
            .find(|user| user.username == entry.user)
        else {
            continue;
        };
        let (has_sso, has_password) = sso_and_password_credentials(db, user.id).await?;
        if has_sso || has_password {
            warn!(
                username = %entry.user,
                has_sso,
                has_password,
                "step_up_interval.exempt_users lists a user with an SSO or password credential; the entry will not be applied"
            );
            warned += 1;
        }
    }
    Ok(warned)
}

/// The OpenSSH SHA256 fingerprint of the key a row holds, `None` when the
/// stored text is not a key.
fn stored_key_fingerprint(row: &entities::PublicKeyCredential::Model) -> Option<String> {
    PublicKey::from_openssh(&row.openssh_public_key)
        .ok()
        .map(|key| key.fingerprint(HashAlg::Sha256).to_string())
}

/// The OpenSSH SHA256 fingerprint of each given public key row of the user.
///
/// `None` when there is no row to show a key for: no ids, a row that is gone
/// or belongs to someone else, or a stored key that does not parse.
async fn matched_key_fingerprints(
    db: &DatabaseConnection,
    user_id: UserId,
    pubkey_ids: &[Uuid],
) -> Result<Option<Vec<String>>, WarpgateError> {
    if pubkey_ids.is_empty() {
        return Ok(None);
    }
    let mut fingerprints = Vec::with_capacity(pubkey_ids.len());
    for pubkey_id in pubkey_ids {
        let Some(row) = entities::PublicKeyCredential::Entity::find_by_id(*pubkey_id)
            .one(db)
            .await?
        else {
            return Ok(None);
        };
        if row.user_id != user_id {
            return Ok(None);
        }
        let Some(fingerprint) = stored_key_fingerprint(&row) else {
            return Ok(None);
        };
        fingerprints.push(fingerprint);
    }
    Ok(Some(fingerprints))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ActiveModelTrait, ConnectionTrait, Database};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    fn hours(h: u64) -> Duration {
        Duration::from_secs(h * 3600)
    }

    fn at(base: OffsetDateTime, offset_seconds: i64) -> OffsetDateTime {
        base + time::Duration::seconds(offset_seconds)
    }

    #[test]
    fn unit_is_fresh_none_never_handshaked_is_stale() {
        let now = OffsetDateTime::now_utc();
        assert!(!is_fresh(None, hours(12), now));
    }

    #[test]
    fn unit_is_fresh_recent_stamp_is_fresh() {
        let now = OffsetDateTime::now_utc();
        let last = at(now, -3600); // 1h ago
        assert!(is_fresh(Some(last), hours(12), now));
    }

    #[test]
    fn unit_is_fresh_old_stamp_is_stale() {
        let now = OffsetDateTime::now_utc();
        let last = at(now, -13 * 3600); // 13h ago
        assert!(!is_fresh(Some(last), hours(12), now));
    }

    #[test]
    fn unit_is_fresh_exact_boundary_is_fresh() {
        // At exactly interval ago: still fresh (inclusive boundary).
        let now = OffsetDateTime::now_utc();
        let last = at(now, -12 * 3600);
        assert!(is_fresh(Some(last), hours(12), now));
    }

    #[test]
    fn unit_is_fresh_one_second_past_boundary_is_stale() {
        let now = OffsetDateTime::now_utc();
        let last = at(now, -(12 * 3600 + 1));
        assert!(!is_fresh(Some(last), hours(12), now));
    }

    #[test]
    fn unit_is_fresh_one_ns_past_boundary_is_stale() {
        // Documented behaviour: the boundary is inclusive at `now - interval`
        // (see unit_is_fresh_exact_boundary_is_fresh). One nanosecond older
        // than that is therefore stale - there is no sub-second grace period.
        let now = OffsetDateTime::now_utc();
        let last = now - time::Duration::hours(12) - time::Duration::nanoseconds(1);
        assert!(!is_fresh(Some(last), hours(12), now));
    }

    #[test]
    fn unit_step_up_window_off_is_not_applicable() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            step_up_window(Some(at(now, -3600)), None, now),
            StepUpWindow::NotApplicable
        );
        assert_eq!(step_up_window(None, None, now), StepUpWindow::NotApplicable);
    }

    #[test]
    fn unit_step_up_window_is_last_sso_plus_interval() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            step_up_window(Some(at(now, -3600)), Some(hours(12)), now),
            StepUpWindow::Remaining(hours(11))
        );
    }

    #[test]
    fn unit_step_up_window_closes_when_the_window_passes() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            step_up_window(Some(at(now, -(12 * 3600 + 1))), Some(hours(12)), now),
            StepUpWindow::Expired
        );
        assert_eq!(
            step_up_window(Some(at(now, -12 * 3600)), Some(hours(12)), now),
            StepUpWindow::Remaining(Duration::ZERO)
        );
    }

    #[test]
    fn unit_step_up_window_never_stamped_is_expired() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            step_up_window(None, Some(hours(12)), now),
            StepUpWindow::Expired
        );
    }

    #[test]
    fn unit_step_up_window_follows_an_interval_change() {
        let now = OffsetDateTime::now_utc();
        let last = Some(at(now, -2 * 3600));
        assert_eq!(
            step_up_window(last, Some(hours(12)), now),
            StepUpWindow::Remaining(hours(10))
        );
        // Shorter interval: the same connection is now past its window.
        assert_eq!(
            step_up_window(last, Some(hours(1)), now),
            StepUpWindow::Expired
        );
        // Longer interval extends it; removing it cancels the limit.
        assert_eq!(
            step_up_window(last, Some(hours(24)), now),
            StepUpWindow::Remaining(hours(22))
        );
        assert_eq!(step_up_window(last, None, now), StepUpWindow::NotApplicable);
    }

    #[test]
    fn unit_step_up_window_fresh_sso_extends_the_deadline() {
        let now = OffsetDateTime::now_utc();
        let old = Some(at(now, -(11 * 3600 + 3000)));
        let refreshed = Some(now);
        assert_eq!(
            step_up_window(old, Some(hours(12)), now),
            StepUpWindow::Remaining(Duration::from_secs(600))
        );
        assert_eq!(
            step_up_window(refreshed, Some(hours(12)), now),
            StepUpWindow::Remaining(hours(12))
        );
    }

    #[test]
    fn unit_is_fresh_clock_skew_future_stamp_is_fresh() {
        // Defensive: if the stored stamp somehow lies in the future (clock
        // skew, timezone corruption), don't force an extra SSO prompt.
        // now - last is negative, which is <= interval_td -> fresh.
        let now = OffsetDateTime::now_utc();
        let last = at(now, 60); // 1 min in the future
        assert!(is_fresh(Some(last), hours(12), now));
    }

    const T0: i64 = 1_800_000_000;

    #[test]
    fn sso_stamp_uses_auth_time_not_the_clock() {
        // The provider says the user logged in 10 minutes ago; that is the
        // stamp, not `now`.
        let now = T0 + 600;
        assert_eq!(sso_stamp(Some(T0), T0 + 590, false, now, None), Some(T0));
        assert_eq!(
            sso_stamp(Some(T0), T0 + 590, false, now, Some(T0 - 1)),
            Some(T0)
        );
    }

    #[test]
    fn sso_stamp_ignores_missing_auth_time() {
        assert_eq!(sso_stamp(None, T0, false, T0, None), None);
        assert_eq!(sso_stamp(None, T0, true, T0, Some(T0 - 5)), None);
    }

    #[test]
    fn forced_sso_stamp_ignores_auth_time_before_the_handshake() {
        // A forced handshake that returns a login from before it began did not
        // re-authenticate the user.
        let started = T0 + 1000;
        let now = started + 5;
        assert_eq!(
            sso_stamp(
                Some(started - FORCED_SSO_SKEW_SECS - 1),
                started,
                true,
                now,
                None
            ),
            None
        );
        // Within the skew allowance of the start it is accepted.
        assert_eq!(
            sso_stamp(
                Some(started - FORCED_SSO_SKEW_SECS),
                started,
                true,
                now,
                None
            ),
            Some(started - FORCED_SSO_SKEW_SECS)
        );
        // A login after the start is accepted.
        assert_eq!(
            sso_stamp(Some(started + 2), started, true, now, None),
            Some(started + 2)
        );
    }

    #[test]
    fn forced_sso_stamp_window_is_30_s_each_side() {
        let started = T0 + 1000;
        let now = started + 5;
        // Before the request: -31 refused, -29 accepted as given.
        assert_eq!(
            sso_stamp(Some(started - 31), started, true, now, None),
            None
        );
        assert_eq!(
            sso_stamp(Some(started - 29), started, true, now, None),
            Some(started - 29)
        );
        // Ahead of the clock: +31 refused, +29 accepted as given, not `now`.
        assert_eq!(sso_stamp(Some(now + 31), started, true, now, None), None);
        assert_eq!(
            sso_stamp(Some(now + 29), started, true, now, None),
            Some(now + 29)
        );
        // The unforced path keeps its 120 s allowance.
        assert_eq!(
            sso_stamp(Some(now + 100), started, false, now, None),
            Some(now)
        );
    }

    #[test]
    fn sso_stamp_accepts_an_old_auth_time_when_not_forced_and_newer_than_previous() {
        let started = T0 + 10_000;
        let now = started + 5;
        let old = T0 + 100;
        assert_eq!(sso_stamp(Some(old), started, false, now, None), Some(old));
        assert_eq!(
            sso_stamp(Some(old), started, false, now, Some(old - 1)),
            Some(old)
        );
        // Not newer than what is already stored: left alone.
        assert_eq!(sso_stamp(Some(old), started, false, now, Some(old)), None);
        assert_eq!(
            sso_stamp(Some(old), started, false, now, Some(old + 1)),
            None
        );
    }

    #[test]
    fn sso_stamp_clamps_future_auth_time_within_skew() {
        let now = T0;
        assert_eq!(
            sso_stamp(Some(now + SSO_STAMP_SKEW_SECS), now, false, now, None),
            Some(now)
        );
    }

    #[test]
    fn forced_sso_stamp_is_auth_time_itself_never_now() {
        // Forced, a future auth_time within the skew is stamped as given, not
        // replaced by our clock; unforced it is clamped to `now`.
        let now = T0;
        for ahead in [1, FORCED_SSO_SKEW_SECS] {
            assert_eq!(
                sso_stamp(Some(now + ahead), now, true, now, None),
                Some(now + ahead)
            );
            assert_eq!(
                sso_stamp(Some(now + ahead), now, false, now, None),
                Some(now)
            );
        }
        // A past auth_time inside the window is stamped as given too.
        assert_eq!(
            sso_stamp(Some(now - 5), now, true, now, None),
            Some(now - 5)
        );
    }

    #[test]
    fn sso_stamp_ignores_auth_time_beyond_skew() {
        let now = T0;
        assert_eq!(
            sso_stamp(Some(now + SSO_STAMP_SKEW_SECS + 1), now, false, now, None),
            None
        );
        assert_eq!(
            sso_stamp(
                Some(now + FORCED_SSO_SKEW_SECS + 1),
                now,
                true,
                now,
                Some(now - 50)
            ),
            None
        );
    }

    #[test]
    fn sso_stamp_never_moves_backwards() {
        let now = T0 + 1000;
        // Older, equal: unchanged.
        assert_eq!(
            sso_stamp(Some(T0 + 10), now, false, now, Some(T0 + 20)),
            None
        );
        assert_eq!(
            sso_stamp(Some(T0 + 20), now, false, now, Some(T0 + 20)),
            None
        );
        // A previous stamp ahead of the clock (skew) is not overwritten by now.
        assert_eq!(
            sso_stamp(Some(now + 60), now, false, now, Some(now + 90)),
            None
        );
        // Newer: moves forward.
        assert_eq!(
            sso_stamp(Some(T0 + 30), now, false, now, Some(T0 + 20)),
            Some(T0 + 30)
        );
    }

    #[test]
    fn reauth_max_age_leaves_a_margin_of_a_quarter_capped_at_an_hour() {
        // 12h: the margin is capped at 1h.
        assert_eq!(reauth_max_age(hours(12)), hours(11));
        // 2h: a quarter is 30 min.
        assert_eq!(
            reauth_max_age(hours(2)),
            Duration::from_secs(2 * 3600 - 1800)
        );
        assert_eq!(reauth_max_age(Duration::ZERO), Duration::ZERO);
        assert_eq!(
            reauth_max_age(Duration::from_secs(3)),
            Duration::from_secs(3)
        );
        assert_eq!(
            reauth_max_age(Duration::MAX),
            Duration::MAX - REAUTH_MARGIN_CAP
        );
    }

    #[test]
    fn a_login_just_inside_the_interval_is_not_recent_enough() {
        let now = OffsetDateTime::now_utc();
        let interval = hours(12);
        // The provider session is `interval - 5 s` old: inside the interval,
        // but it would expire seconds after the return.
        let auth_time = now.unix_timestamp() - 12 * 3600 + 5;
        let stamp = sso_stamp(Some(auth_time), 0, false, now.unix_timestamp(), None);
        let stamp = stamp.and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok());
        assert!(!is_recent_enough(stamp, interval, now));
        assert!(is_fresh(stamp, interval, now));
    }

    #[test]
    fn a_login_inside_max_age_is_recent_enough() {
        let now = OffsetDateTime::now_utc();
        let interval = hours(12);
        let max_age = reauth_max_age(interval).as_secs().cast_signed();
        let inside = OffsetDateTime::from_unix_timestamp(now.unix_timestamp() - max_age + 1);
        assert!(is_recent_enough(inside.ok(), interval, now));
        // Exactly max_age old is not newer than `now - max_age`.
        let edge = OffsetDateTime::from_unix_timestamp(now.unix_timestamp() - max_age);
        assert!(!is_recent_enough(edge.ok(), interval, now));
        assert!(!is_recent_enough(None, interval, now));
    }

    async fn setup_db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&conn).await.unwrap();
        conn
    }

    async fn insert_user_and_pubkey(db: &DatabaseConnection) -> Uuid {
        let user_id = UserId(Uuid::new_v4());
        entities::User::ActiveModel {
            id: Set(user_id),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            provider: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            creator_user_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();

        let pubkey_id = Uuid::new_v4();
        entities::PublicKeyCredential::ActiveModel {
            id: Set(pubkey_id),
            user_id: Set(user_id),
            label: Set("test".into()),
            date_added: Set(None),
            last_used: Set(None),
            last_sso_at: Set(None),
            openssh_public_key: Set(KEY_A.into()),
        }
        .insert(db)
        .await
        .unwrap();

        pubkey_id
    }

    #[tokio::test]
    async fn unit_get_pubkey_last_sso_at_returns_none_when_never_stamped() {
        let db = setup_db().await;
        let pubkey_id = insert_user_and_pubkey(&db).await;

        let got = get_pubkey_last_sso_at(&db, &presented(pubkey_id, FP_A))
            .await
            .unwrap();
        assert_eq!(got, None);
    }

    #[tokio::test]
    async fn unit_get_pubkey_last_sso_at_returns_none_for_missing_row() {
        let db = setup_db().await;
        let missing = Uuid::new_v4();

        let got = get_pubkey_last_sso_at(&db, &presented(missing, FP_A))
            .await
            .unwrap();
        assert_eq!(got, None);
    }

    #[tokio::test]
    async fn unit_update_pubkey_last_sso_at_roundtrip() {
        let db = setup_db().await;
        let pubkey_id = insert_user_and_pubkey(&db).await;

        let now = OffsetDateTime::now_utc();
        let rows_affected = update_pubkey_last_sso_at(&db, &presented(pubkey_id, FP_A), now)
            .await
            .unwrap();
        assert_eq!(rows_affected, 1, "expected exactly one row updated");

        let got = get_pubkey_last_sso_at(&db, &presented(pubkey_id, FP_A))
            .await
            .unwrap();

        // Sub-second precision can get truncated by SQLite; compare at
        // whole-second granularity.
        let got = got.expect("expected Some(ts)");
        assert_eq!(got.unix_timestamp(), now.unix_timestamp());
    }

    #[tokio::test]
    async fn unit_update_pubkey_last_sso_at_missing_row_returns_zero() {
        // Defensive: row may have been deleted between validate and stamp.
        // Nothing is updated - rows_affected == 0 and we don't error, so the auth flow doesn't fail hard on a race.
        let db = setup_db().await;
        let missing = Uuid::new_v4();
        let now = OffsetDateTime::now_utc();

        let rows_affected = update_pubkey_last_sso_at(&db, &presented(missing, FP_A), now)
            .await
            .unwrap();
        assert_eq!(rows_affected, 0);
    }

    /// A key stored in the row after the client signed in neither gets the
    /// stamp of that sign-in nor lends its own stamp to the earlier key.
    #[tokio::test]
    async fn a_key_replaced_during_the_sign_in_shares_no_stamp_with_the_old_one() {
        let db = setup_db().await;
        let row = insert_user_and_pubkey(&db).await;
        let (old, new) = (presented(row, FP_A), presented(row, FP_B));
        let now = OffsetDateTime::now_utc();

        rewrite_key(&db, row, KEY_B).await;
        assert_eq!(update_pubkey_last_sso_at(&db, &old, now).await.unwrap(), 0);
        assert_eq!(get_pubkey_last_sso_at(&db, &new).await.unwrap(), None);

        assert_eq!(update_pubkey_last_sso_at(&db, &new, now).await.unwrap(), 1);
        assert_eq!(get_pubkey_last_sso_at(&db, &old).await.unwrap(), None);
        assert!(get_pubkey_last_sso_at(&db, &new).await.unwrap().is_some());
    }

    /// The same when the key is replaced between the read of the row and the
    /// write of the stamp.
    #[tokio::test]
    async fn a_key_replaced_just_before_the_stamp_is_written_does_not_get_it() {
        let db = setup_db().await;
        let row_id = insert_user_and_pubkey(&db).await;
        let read = row_of_presented_key(&db, &presented(row_id, FP_A))
            .await
            .unwrap()
            .expect("the row holds the key");

        rewrite_key(&db, row_id, KEY_B).await;
        let written = stamp_unless_replaced(&db, &read, OffsetDateTime::now_utc())
            .await
            .unwrap();

        assert_eq!(written, 0);
        let new = presented(row_id, FP_B);
        assert_eq!(get_pubkey_last_sso_at(&db, &new).await.unwrap(), None);
    }

    // --- `step_up_interval.exempt_users` -----------------------------------

    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPu/YbG0OTn/9QBTFDjJBQQhHk5XIRPXKYWNHm21np1q";
    const FP_A: &str = "SHA256:dCsd+OZuerpGdJl7d6JN1z8Qe4jKnWrhUHtPhQ2Ghtg";
    const KEY_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINlugWu1+DBB3PR2myFjhALc5Jug2vLAzEBjnb0SUe9o";
    const FP_B: &str = "SHA256:AhPclk0CCWxTYKmTC3eRTLDlONSTMyVg6sOgAoV+Kwc";

    /// A service user that has no credentials yet; the name is unique per
    /// test so log lines can be told apart in the shared capture.
    async fn service_user(db: &DatabaseConnection) -> (UserId, String) {
        let user_id = UserId(Uuid::new_v4());
        let username = format!("qa-{user_id}");
        entities::User::ActiveModel {
            id: Set(user_id),
            username: Set(username.clone()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            provider: Set(None),
            creator_user_id: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
        }
        .insert(db)
        .await
        .unwrap();
        (user_id, username)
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

    async fn add_password(db: &DatabaseConnection, user_id: UserId) {
        entities::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            argon_hash: Set("not-a-real-hash".into()),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn add_sso(db: &DatabaseConnection, user_id: UserId) {
        entities::SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            provider: Set(None),
            email: Set(Some("qa@example.com".into())),
            subject: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// What a client that signed in with exactly the keys these rows hold now
    /// presented: no row was rewritten while the sign-in was in progress. A
    /// missing row or a stored key that does not parse presents nothing.
    async fn presented_by_rows(
        db: &DatabaseConnection,
        pubkey_ids: &[Uuid],
    ) -> Vec<AuthenticatedKey> {
        let mut presented = Vec::new();
        for row_id in pubkey_ids {
            let Ok(Some(row)) = entities::PublicKeyCredential::Entity::find_by_id(*row_id)
                .one(db)
                .await
            else {
                continue;
            };
            if let Ok(key) = PublicKey::from_openssh(&row.openssh_public_key) {
                presented.push(AuthenticatedKey {
                    row_id: *row_id,
                    fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
                });
            }
        }
        presented
    }

    /// `ssh_step_up_exemption` for a client that presented what the rows hold.
    async fn exemption_for_rows(
        db: &DatabaseConnection,
        step_up: &StepUpIntervalConfig,
        user_id: UserId,
        username: &str,
        pubkey_ids: &[Uuid],
        target_name: &str,
    ) -> Result<StepUpExemption, WarpgateError> {
        let presented = presented_by_rows(db, pubkey_ids).await;
        ssh_step_up_exemption(
            db,
            step_up,
            user_id,
            username,
            pubkey_ids,
            &presented,
            target_name,
        )
        .await
    }

    fn presented(row_id: Uuid, fingerprint: &str) -> AuthenticatedKey {
        AuthenticatedKey {
            row_id,
            fingerprint: fingerprint.to_owned(),
        }
    }

    async fn rewrite_key(db: &DatabaseConnection, row_id: Uuid, openssh: &str) {
        entities::PublicKeyCredential::Entity::update_many()
            .set(entities::PublicKeyCredential::ActiveModel {
                openssh_public_key: Set(openssh.into()),
                ..Default::default()
            })
            .filter(entities::PublicKeyCredential::Column::Id.eq(row_id))
            .exec(db)
            .await
            .unwrap();
    }

    fn applies(fingerprints: &[&str]) -> StepUpExemption {
        StepUpExemption::Applies(fingerprints.iter().map(|f| (*f).to_owned()).collect())
    }

    fn exempt_entry(user: &str, keys: &[&str], targets: Option<&[&str]>) -> StepUpExemptUser {
        StepUpExemptUser {
            user: user.into(),
            keys: keys.iter().map(|k| (*k).to_owned()).collect(),
            targets: targets.map(|t| t.iter().map(|t| (*t).to_owned()).collect()),
        }
    }

    fn exempt_config(entries: Vec<StepUpExemptUser>) -> StepUpIntervalConfig {
        StepUpIntervalConfig {
            ssh: Some(hours(12)),
            exempt_users: entries,
            ..Default::default()
        }
    }

    /// Log lines this test binary captured for one username.
    fn logged_for(username: &str) -> Vec<std::collections::HashMap<&'static str, String>> {
        crate::approvals::tests::audit_events()
            .lock()
            .unwrap()
            .iter()
            .filter(|values| values.get("username").map(String::as_str) == Some(username))
            .cloned()
            .collect()
    }

    fn message_of<'a>(values: &'a std::collections::HashMap<&'static str, String>) -> &'a str {
        values.get("message").map_or("", String::as_str)
    }

    #[tokio::test]
    async fn unit_exempt_user_with_only_a_listed_key_passes_and_logs_nothing_yet() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        crate::approvals::tests::audit_events();

        let got = exemption_for_rows(&db, &config, user_id, &username, &[key], "prod")
            .await
            .unwrap();

        assert_eq!(got, applies(&[FP_A]));
        assert!(got.applies());
        // The sign-in is logged by the caller once it has been accepted.
        assert!(logged_for(&username).is_empty());
    }

    #[tokio::test]
    async fn unit_exempt_user_with_a_password_credential_is_not_exempt() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        add_password(&db, user_id).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        crate::approvals::tests::audit_events();

        let got = exemption_for_rows(&db, &config, user_id, &username, &[key], "prod")
            .await
            .unwrap();

        assert_eq!(
            got,
            StepUpExemption::Ignored(StepUpExemptionIgnored::HasPasswordCredential)
        );
        let logged = logged_for(&username);
        assert_eq!(logged.len(), 1, "exactly one line: {logged:?}");
        assert!(
            message_of(&logged[0]).contains("step-up exemption ignored")
                && message_of(&logged[0]).contains("password credential"),
            "{logged:?}"
        );
    }

    #[tokio::test]
    async fn unit_exempt_user_with_an_sso_credential_is_not_exempt() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        add_sso(&db, user_id).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        crate::approvals::tests::audit_events();

        let got = exemption_for_rows(&db, &config, user_id, &username, &[key], "prod")
            .await
            .unwrap();

        assert_eq!(
            got,
            StepUpExemption::Ignored(StepUpExemptionIgnored::HasSsoCredential)
        );
        let logged = logged_for(&username);
        assert_eq!(logged.len(), 1, "exactly one line: {logged:?}");
        assert!(
            message_of(&logged[0]).contains("step-up exemption ignored")
                && message_of(&logged[0]).contains("SSO credential"),
            "{logged:?}"
        );
    }

    #[tokio::test]
    async fn unit_user_not_on_the_list_is_not_exempt_and_nothing_is_logged() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let config = exempt_config(vec![exempt_entry("someone-else", &[FP_A], None)]);
        crate::approvals::tests::audit_events();

        let got = exemption_for_rows(&db, &config, user_id, &username, &[key], "prod")
            .await
            .unwrap();
        assert_eq!(got, StepUpExemption::NotListed);
        assert!(logged_for(&username).is_empty());

        // Off by default: an empty list exempts nobody.
        let got = exemption_for_rows(
            &db,
            &exempt_config(vec![]),
            user_id,
            &username,
            &[key],
            "prod",
        )
        .await
        .unwrap();
        assert_eq!(got, StepUpExemption::NotListed);
    }

    #[tokio::test]
    async fn unit_username_must_match_exactly() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        for listed in [
            username.to_uppercase(),
            format!("{username} "),
            format!("{username}2"),
        ] {
            let config = exempt_config(vec![exempt_entry(&listed, &[FP_A], None)]);
            let got = exemption_for_rows(&db, &config, user_id, &username, &[key], "prod")
                .await
                .unwrap();
            assert_eq!(got, StepUpExemption::NotListed, "listed as {listed:?}");
        }
    }

    #[tokio::test]
    async fn unit_a_key_that_is_not_listed_is_not_exempt() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let listed = add_key(&db, user_id, KEY_A).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);

        // Signing in with a key the entry does not list.
        let other = add_key(&db, user_id, KEY_B).await;
        let got = exemption_for_rows(&db, &config, user_id, &username, &[other], "prod")
            .await
            .unwrap();
        assert_eq!(
            got,
            StepUpExemption::Ignored(StepUpExemptionIgnored::KeyNotListed)
        );

        // A key added after the entry was written is covered by nothing, even
        // when it signs in next to the listed one.
        let got = exemption_for_rows(&db, &config, user_id, &username, &[listed, other], "prod")
            .await
            .unwrap();
        assert_eq!(
            got,
            StepUpExemption::Ignored(StepUpExemptionIgnored::KeyNotListed)
        );

        // The listed one alone still passes.
        let got = exemption_for_rows(&db, &config, user_id, &username, &[listed], "prod")
            .await
            .unwrap();
        assert_eq!(got, applies(&[FP_A]));
    }

    #[tokio::test]
    async fn unit_replacing_a_listed_key_with_another_stops_the_exemption() {
        // The admin endpoints rewrite a key row in place, keeping its id.
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        entities::PublicKeyCredential::Entity::update_many()
            .set(entities::PublicKeyCredential::ActiveModel {
                openssh_public_key: Set(KEY_B.into()),
                ..Default::default()
            })
            .filter(entities::PublicKeyCredential::Column::Id.eq(key))
            .exec(&db)
            .await
            .unwrap();

        let got = exemption_for_rows(&db, &config, user_id, &username, &[key], "prod")
            .await
            .unwrap();
        assert_eq!(
            got,
            StepUpExemption::Ignored(StepUpExemptionIgnored::KeyNotListed)
        );
    }

    #[tokio::test]
    async fn unit_a_row_rewritten_to_a_listed_key_during_sign_in_is_not_exempt() {
        // The client signed in with KEY_B, which the entry does not list. The
        // admin endpoints rewrite a key row in place, so before the exemption
        // is decided the row holds KEY_A, which it does list.
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let row = add_key(&db, user_id, KEY_B).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        let signed_in_with = [presented(row, FP_B)];
        rewrite_key(&db, row, KEY_A).await;

        let got = ssh_step_up_exemption(
            &db,
            &config,
            user_id,
            &username,
            &[row],
            &signed_in_with,
            "prod",
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            StepUpExemption::Ignored(StepUpExemptionIgnored::KeyChangedSinceSignIn)
        );
        assert!(!got.applies());

        // The same sign-in with the row not rewritten is covered by nothing.
        rewrite_key(&db, row, KEY_B).await;
        let got = ssh_step_up_exemption(
            &db,
            &config,
            user_id,
            &username,
            &[row],
            &signed_in_with,
            "prod",
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            StepUpExemption::Ignored(StepUpExemptionIgnored::KeyNotListed)
        );
    }

    #[tokio::test]
    async fn unit_the_listing_is_decided_on_the_key_the_client_presented() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let row = add_key(&db, user_id, KEY_A).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);

        let check = |presented: Vec<AuthenticatedKey>| {
            let (db, config, username) = (&db, &config, &username);
            async move {
                ssh_step_up_exemption(db, config, user_id, username, &[row], &presented, "prod")
                    .await
                    .unwrap()
            }
        };
        let changed = StepUpExemption::Ignored(StepUpExemptionIgnored::KeyChangedSinceSignIn);

        // The row holds a listed key and the client presented that key.
        assert_eq!(check(vec![presented(row, FP_A)]).await, applies(&[FP_A]));
        // Nothing was recorded for the matched row.
        assert_eq!(check(vec![]).await, changed, "no key recorded");
        assert_eq!(
            check(vec![presented(Uuid::new_v4(), FP_A)]).await,
            changed,
            "a key recorded for a different row"
        );
        // The row holds the listed key but the client presented another one.
        assert_eq!(
            check(vec![presented(row, FP_B)]).await,
            changed,
            "an unlisted key presented for a listed row"
        );
        // Two different keys presented for one row: both cannot be the row's.
        assert_eq!(
            check(vec![presented(row, FP_A), presented(row, FP_B)]).await,
            changed,
            "an unlisted key presented next to a listed one"
        );
        // The same key presented twice is still that key.
        assert_eq!(
            check(vec![presented(row, FP_A), presented(row, FP_A)]).await,
            applies(&[FP_A])
        );
    }

    #[tokio::test]
    async fn unit_every_matched_row_needs_a_presented_key() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let a = add_key(&db, user_id, KEY_A).await;
        let b = add_key(&db, user_id, KEY_B).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A, FP_B], None)]);

        // Row `b` matched but the sign-in recorded a key only for `a`.
        let got = ssh_step_up_exemption(
            &db,
            &config,
            user_id,
            &username,
            &[a, b],
            &[presented(a, FP_A)],
            "prod",
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            StepUpExemption::Ignored(StepUpExemptionIgnored::KeyChangedSinceSignIn)
        );

        let got = ssh_step_up_exemption(
            &db,
            &config,
            user_id,
            &username,
            &[a, b],
            &[presented(a, FP_A), presented(b, FP_B)],
            "prod",
        )
        .await
        .unwrap();
        assert!(got.applies(), "{got:?}");
    }

    #[test]
    fn unit_public_key_fingerprint_is_the_openssh_sha256_of_the_wire_key() {
        use data_encoding::BASE64;

        for (openssh, fingerprint) in [(KEY_A, FP_A), (KEY_B, FP_B)] {
            let blob = BASE64
                .decode(openssh.split(' ').nth(1).unwrap().as_bytes())
                .unwrap();
            assert_eq!(public_key_fingerprint(&blob).as_deref(), Some(fingerprint));
        }
        assert_eq!(public_key_fingerprint(b"not a key"), None);
        assert_eq!(public_key_fingerprint(&[]), None);
    }

    #[tokio::test]
    async fn unit_no_matched_key_or_an_unreadable_one_is_not_exempt() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        let ignored = StepUpExemption::Ignored(StepUpExemptionIgnored::KeyNotListed);

        let got = exemption_for_rows(&db, &config, user_id, &username, &[], "prod")
            .await
            .unwrap();
        assert_eq!(got, ignored, "no matched key row");

        let got = exemption_for_rows(&db, &config, user_id, &username, &[Uuid::new_v4()], "prod")
            .await
            .unwrap();
        assert_eq!(got, ignored, "key row that is gone");

        let garbled = add_key(&db, user_id, "ssh-ed25519 AAAA").await;
        let got = exemption_for_rows(&db, &config, user_id, &username, &[garbled], "prod")
            .await
            .unwrap();
        assert_eq!(got, ignored, "stored key that does not parse");

        // Someone else's key row is not this user's key.
        let (other_user, _) = service_user(&db).await;
        let theirs = add_key(&db, other_user, KEY_A).await;
        let got = exemption_for_rows(&db, &config, user_id, &username, &[theirs], "prod")
            .await
            .unwrap();
        assert_eq!(got, ignored, "key row of another user");
    }

    #[tokio::test]
    async fn unit_targets_limit_where_the_exemption_applies() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let config = exempt_config(vec![exempt_entry(
            &username,
            &[FP_A],
            Some(&["staging", "build-1"]),
        )]);
        let check = |target: &'static str| {
            let (db, config, username) = (&db, &config, &username);
            async move {
                exemption_for_rows(db, config, user_id, username, &[key], target)
                    .await
                    .unwrap()
            }
        };

        assert_eq!(check("staging").await, applies(&[FP_A]));
        assert_eq!(check("build-1").await, applies(&[FP_A]));
        let refused = StepUpExemption::Ignored(StepUpExemptionIgnored::TargetNotListed);
        assert_eq!(check("prod").await, refused);
        assert_eq!(check("Staging").await, refused, "names are exact");
        assert_eq!(check("staging2").await, refused);
        assert_eq!(check("").await, refused, "no target chosen yet");
    }

    #[tokio::test]
    async fn unit_without_targets_every_target_is_covered() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        for target in ["prod", "staging", ""] {
            let got = exemption_for_rows(&db, &config, user_id, &username, &[key], target)
                .await
                .unwrap();
            assert_eq!(got, applies(&[FP_A]), "target {target:?}");
        }
    }

    #[tokio::test]
    async fn unit_applies_returns_the_fingerprints_of_every_matched_key_in_order() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key_a = add_key(&db, user_id, KEY_A).await;
        let key_b = add_key(&db, user_id, KEY_B).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A, FP_B], None)]);

        let got = exemption_for_rows(&db, &config, user_id, &username, &[key_b, key_a], "prod")
            .await
            .unwrap();
        assert_eq!(got, applies(&[FP_B, FP_A]));
    }

    #[tokio::test]
    async fn unit_two_entries_for_one_user_apply_on_their_own() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key_a = add_key(&db, user_id, KEY_A).await;
        let key_b = add_key(&db, user_id, KEY_B).await;
        let config = exempt_config(vec![
            exempt_entry(&username, &[FP_A], Some(&["staging"])),
            exempt_entry(&username, &[FP_B], None),
        ]);
        let run = |key: Uuid, target: &'static str| {
            let (db, config, username) = (&db, &config, &username);
            async move {
                exemption_for_rows(db, config, user_id, username, &[key], target)
                    .await
                    .unwrap()
            }
        };

        assert_eq!(run(key_a, "staging").await, applies(&[FP_A]));
        assert_eq!(run(key_b, "prod").await, applies(&[FP_B]));
        assert_eq!(
            run(key_a, "prod").await,
            StepUpExemption::Ignored(StepUpExemptionIgnored::TargetNotListed)
        );
    }

    #[tokio::test]
    async fn unit_a_database_error_is_an_error_not_an_exemption() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let config = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        db.execute_unprepared("DROP TABLE credentials_sso")
            .await
            .unwrap();

        let got = exemption_for_rows(&db, &config, user_id, &username, &[key], "prod").await;
        assert!(got.is_err(), "{got:?}");
    }

    #[test]
    fn unit_grant_still_holds_only_for_identical_non_empty_fingerprints() {
        let a = vec![FP_A.to_owned()];
        let ab = vec![FP_A.to_owned(), FP_B.to_owned()];
        assert!(grant_still_holds(Some(&a), &a));
        assert!(grant_still_holds(Some(&ab), &ab));
        // Another key, a different set, or no readable key.
        assert!(!grant_still_holds(Some(&ab), &a));
        assert!(!grant_still_holds(Some(&[FP_B.to_owned()]), &a));
        assert!(!grant_still_holds(None, &a));
        // A grant with no fingerprint never holds, whatever was read.
        assert!(!grant_still_holds(Some(&[]), &[]));
        assert!(!grant_still_holds(None, &[]));
        assert!(!grant_still_holds(Some(&a), &[]));
    }

    #[tokio::test]
    async fn unit_credential_change_none_while_the_grant_still_holds() {
        let db = setup_db().await;
        let (user_id, _) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let fps = vec![FP_A.to_owned()];

        let got = exempt_credential_change(&db, user_id, &[key], &fps)
            .await
            .unwrap();
        assert_eq!(got, None);

        // A key added to the user later is not this sign-in's key.
        add_key(&db, user_id, KEY_B).await;
        let got = exempt_credential_change(&db, user_id, &[key], &fps)
            .await
            .unwrap();
        assert_eq!(got, None);
    }

    #[tokio::test]
    async fn unit_credential_change_deleting_the_key_row() {
        let db = setup_db().await;
        let (user_id, _) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        entities::PublicKeyCredential::Entity::delete_by_id(key)
            .exec(&db)
            .await
            .unwrap();

        let got = exempt_credential_change(&db, user_id, &[key], &[FP_A.to_owned()])
            .await
            .unwrap();
        assert_eq!(got, Some(ExemptCredentialChange::KeyChanged));
    }

    #[tokio::test]
    async fn unit_credential_change_replacing_the_key() {
        let db = setup_db().await;
        let (user_id, _) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let fps = vec![FP_A.to_owned()];

        // Rewritten in place, keeping its id (what the admin endpoints do).
        entities::PublicKeyCredential::Entity::update_many()
            .set(entities::PublicKeyCredential::ActiveModel {
                openssh_public_key: Set(KEY_B.into()),
                ..Default::default()
            })
            .filter(entities::PublicKeyCredential::Column::Id.eq(key))
            .exec(&db)
            .await
            .unwrap();
        let got = exempt_credential_change(&db, user_id, &[key], &fps)
            .await
            .unwrap();
        assert_eq!(got, Some(ExemptCredentialChange::KeyChanged));

        // A row that now belongs to someone else, or no longer parses.
        let (other_user, _) = service_user(&db).await;
        let theirs = add_key(&db, other_user, KEY_A).await;
        let got = exempt_credential_change(&db, user_id, &[theirs], &fps)
            .await
            .unwrap();
        assert_eq!(got, Some(ExemptCredentialChange::KeyChanged));
        let garbled = add_key(&db, user_id, "ssh-ed25519 AAAA").await;
        let got = exempt_credential_change(&db, user_id, &[garbled], &fps)
            .await
            .unwrap();
        assert_eq!(got, Some(ExemptCredentialChange::KeyChanged));
    }

    #[tokio::test]
    async fn unit_credential_change_nothing_recorded_never_holds() {
        let db = setup_db().await;
        let (user_id, _) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;

        for (ids, fps) in [(vec![], vec![]), (vec![key], vec![])] {
            let got = exempt_credential_change(&db, user_id, &ids, &fps)
                .await
                .unwrap();
            assert_eq!(got, Some(ExemptCredentialChange::KeyChanged));
        }
    }

    #[tokio::test]
    async fn unit_credential_change_password_or_sso_added() {
        let db = setup_db().await;
        let (pw, _) = service_user(&db).await;
        let pw_key = add_key(&db, pw, KEY_A).await;
        let (sso, _) = service_user(&db).await;
        let sso_key = add_key(&db, sso, KEY_A).await;
        let fps = vec![FP_A.to_owned()];
        assert_eq!(
            exempt_credential_change(&db, pw, &[pw_key], &fps)
                .await
                .unwrap(),
            None
        );

        add_password(&db, pw).await;
        add_sso(&db, sso).await;

        assert_eq!(
            exempt_credential_change(&db, pw, &[pw_key], &fps)
                .await
                .unwrap(),
            Some(ExemptCredentialChange::PasswordCredentialAdded)
        );
        assert_eq!(
            exempt_credential_change(&db, sso, &[sso_key], &fps)
                .await
                .unwrap(),
            Some(ExemptCredentialChange::SsoCredentialAdded)
        );
    }

    #[tokio::test]
    async fn unit_exempt_revocation_follows_the_users_current_name() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let fps = vec![FP_A.to_owned()];
        let cfg = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        let keys = [key];
        let check = || exempt_grant_revocation(&db, Some(&cfg), user_id, &keys, &fps, "t");
        assert_eq!(check().await.unwrap(), None);

        // An admin renames the user: no entry names it any more.
        entities::User::Entity::update_many()
            .col_expr(
                entities::User::Column::Username,
                sea_orm::sea_query::Expr::value(format!("{username}-renamed")),
            )
            .filter(entities::User::Column::Id.eq(user_id))
            .exec(&db)
            .await
            .unwrap();
        assert_eq!(
            check().await.unwrap(),
            Some(ExemptRevocation::NoLongerListed)
        );
    }

    #[tokio::test]
    async fn unit_exempt_revocation_a_deleted_user_closes_at_once() {
        let db = setup_db().await;
        let (user_id, username) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        let fps = vec![FP_A.to_owned()];
        let cfg = exempt_config(vec![exempt_entry(&username, &[FP_A], None)]);
        db.execute_unprepared("PRAGMA foreign_keys = OFF")
            .await
            .unwrap();
        entities::User::Entity::delete_by_id(user_id)
            .exec(&db)
            .await
            .unwrap();
        let got = exempt_grant_revocation(&db, Some(&cfg), user_id, &[key], &fps, "t").await;
        assert_eq!(got.unwrap(), Some(ExemptRevocation::UserDeleted));
    }

    #[tokio::test]
    async fn unit_credential_change_a_database_error_is_an_error() {
        let db = setup_db().await;
        let (user_id, _) = service_user(&db).await;
        let key = add_key(&db, user_id, KEY_A).await;
        db.execute_unprepared("DROP TABLE credentials_public_key")
            .await
            .unwrap();
        let got = exempt_credential_change(&db, user_id, &[key], &[FP_A.to_owned()]).await;
        assert!(got.is_err(), "{got:?}");
    }

    #[test]
    fn unit_exemption_still_listed_follows_the_live_config() {
        let fps = vec![FP_A.to_owned()];
        let cfg = exempt_config(vec![exempt_entry("qa", &[FP_A], Some(&["staging"]))]);
        assert!(exemption_still_listed(Some(&cfg), "qa", &fps, "staging"));
        // user removed or renamed
        assert!(!exemption_still_listed(Some(&cfg), "qa2", &fps, "staging"));
        assert!(!exemption_still_listed(
            Some(&exempt_config(vec![])),
            "qa",
            &fps,
            "staging"
        ));
        // key no longer listed, or one more key in use than is listed
        let other = exempt_config(vec![exempt_entry("qa", &[FP_B], Some(&["staging"]))]);
        assert!(!exemption_still_listed(Some(&other), "qa", &fps, "staging"));
        let both = vec![FP_A.to_owned(), FP_B.to_owned()];
        assert!(!exemption_still_listed(Some(&cfg), "qa", &both, "staging"));
        // target no longer listed
        assert!(!exemption_still_listed(Some(&cfg), "qa", &fps, "prod"));
        // step-up config gone, or no key recorded
        assert!(!exemption_still_listed(None, "qa", &fps, "staging"));
        assert!(!exemption_still_listed(Some(&cfg), "qa", &[], "staging"));
    }

    #[tokio::test]
    async fn unit_startup_check_reports_listed_users_with_sso_or_password() {
        let db = setup_db().await;
        let (clean, clean_name) = service_user(&db).await;
        add_key(&db, clean, KEY_A).await;
        let (pw, pw_name) = service_user(&db).await;
        add_password(&db, pw).await;
        let (sso, sso_name) = service_user(&db).await;
        add_sso(&db, sso).await;
        let (_unlisted, _) = service_user(&db).await;
        let config = exempt_config(vec![
            exempt_entry(&clean_name, &[FP_A], None),
            exempt_entry(&pw_name, &[FP_A], None),
            exempt_entry(&sso_name, &[FP_A], None),
            exempt_entry("no-such-user", &[FP_A], None),
        ]);
        assert_eq!(
            warn_exempt_users_with_credentials(&db, &config)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            warn_exempt_users_with_credentials(&db, &exempt_config(vec![]))
                .await
                .unwrap(),
            0
        );
    }
}
