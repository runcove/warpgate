//! The audit entry for a signed-in user who asked for an existing target they
//! may not use, and how repeats of it are counted.
//!
//! One page load is many requests, and clients retry. A node logs the first
//! refusal of a user, target and protocol at once, with `attempts` 1, and only
//! counts those of the next [`REFUSAL_LOG_WINDOW`]. If there were any, one more
//! entry at the end of the window has their number as its `attempts` and the
//! session and client address of the latest. The counts are in memory, so a
//! restart loses those not yet logged. A name that matches no target writes
//! nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep_until};
use tracing::Span;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{Protocol, Target, TargetId, UserId, UserSessionId, WarpgateError};

use crate::logging::AuditEvent;
use crate::{
    AuthorizedIdentity, ConfigProvider, Services, TargetAuthorization, authorize_for_target,
};

/// For how long after the entry of a refusal further ones of the same user,
/// target and protocol are only counted.
pub const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(10 * 60);

/// How many windows a node keeps open. Past it a refusal is logged at once and
/// not tracked, so none is dropped.
const MAX_REMEMBERED: usize = 10_000;

/// The `reason` of every entry: none of the user's roles gives the target.
const NOT_AUTHORIZED: &str = "not authorized";

/// Where a request for a target came from.
pub struct RequestOrigin {
    /// `None` for an HTTP request made with an API token, and for a Kubernetes
    /// request that would have opened a session
    pub session_id: Option<UserSessionId>,
    pub client_ip: Option<String>,
}

type Key = (UserId, TargetId, Protocol);

/// The refusals counted since the one logged at the start of a window.
struct Repeats {
    count: u64,
    /// The entry of the latest one
    latest: AuditEvent,
    /// Where the latest one happened: its entry gets the span's fields
    span: Span,
}

/// The open windows of this node. `None` until a refusal is repeated.
#[derive(Clone, Default)]
pub struct TargetRefusals {
    windows: Arc<Mutex<HashMap<Key, Option<Repeats>>>>,
}

impl TargetRefusals {
    fn windows(&self) -> MutexGuard<'_, HashMap<Key, Option<Repeats>>> {
        self.windows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Logs `entry` and opens a window for `key`, or counts it in the open one.
    fn record(&self, key: Key, entry: AuditEvent) {
        {
            let mut windows = self.windows();
            if let Some(repeats) = windows.get_mut(&key) {
                let count = repeats.as_ref().map_or(0, |repeats| repeats.count);
                *repeats = Some(Repeats {
                    count: count.saturating_add(1),
                    latest: entry,
                    span: Span::current(),
                });
                return;
            }
            if windows.len() < MAX_REMEMBERED {
                windows.insert(key, None);
                let refusals = self.clone();
                let closes_at = Instant::now() + REFUSAL_LOG_WINDOW;
                tokio::spawn(async move {
                    sleep_until(closes_at).await;
                    refusals.close(key);
                });
            }
        }
        entry.emit();
    }

    /// Forgets the window of `key` and logs its repeats, if it had any.
    fn close(&self, key: Key) {
        let repeats = self.windows().remove(&key).flatten();
        if let Some(Repeats {
            count,
            mut latest,
            span,
        }) = repeats
        {
            if let AuditEvent::TargetAccessRefused { attempts, .. } = &mut latest {
                *attempts = count;
            }
            span.in_scope(|| latest.emit());
        }
    }
}

impl Services {
    /// [`authorize_for_target`], with a refusal written to the audit log.
    pub async fn authorize_target(
        &self,
        identity: &AuthorizedIdentity,
        target: Target,
        origin: RequestOrigin,
    ) -> Result<Option<TargetAuthorization>, WarpgateError> {
        let (target_id, target_name) = (target.id, target.name.clone());
        let authorization =
            authorize_for_target(self.config_provider.as_ref(), identity, target).await?;
        if authorization.is_none() {
            self.audit_target_refused(
                identity.user_info(),
                identity.protocol(),
                target_id,
                &target_name,
                origin,
            );
        }
        Ok(authorization)
    }

    /// [`Self::authorize_target`] for a target asked for by name. As with
    /// [`crate::authorize_for_target_by_name`], a target that does not exist
    /// and one the user may not use are the same `None` to the caller; only the
    /// second is written to the audit log.
    pub async fn authorize_target_by_name(
        &self,
        identity: &AuthorizedIdentity,
        target_name: &str,
        origin: RequestOrigin,
    ) -> Result<Option<TargetAuthorization>, WarpgateError> {
        match self.config_provider.get_target_by_name(target_name).await? {
            Some(target) => self.authorize_target(identity, target, origin).await,
            None => Ok(None),
        }
    }

    /// Writes the audit entry for a refused target, or counts the refusal if
    /// one was written for the same user, target and protocol within
    /// [`REFUSAL_LOG_WINDOW`]. Must be called in a Tokio runtime.
    pub fn audit_target_refused(
        &self,
        user: &AuthStateUserInfo,
        protocol: Protocol,
        target_id: TargetId,
        target_name: &str,
        origin: RequestOrigin,
    ) {
        self.target_refusals.record(
            (user.id, target_id, protocol),
            AuditEvent::TargetAccessRefused {
                session_id: origin.session_id.map(|id| id.0),
                client_ip: origin.client_ip,
                user_id: user.id,
                username: user.username.clone(),
                target_id,
                target_name: target_name.to_owned(),
                protocol,
                reason: NOT_AUTHORIZED,
                attempts: 1,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::sleep;
    use uuid::Uuid;

    use super::*;
    use crate::recordings::test_support::log_events;

    const SECOND: Duration = Duration::from_secs(1);

    fn refusals_of(target_id: TargetId) -> Vec<HashMap<&'static str, String>> {
        log_events()
            .lock()
            .unwrap()
            .iter()
            .filter(|values| {
                values.get("_type").map(String::as_str) == Some("TargetAccessRefused1")
                    && values.get("target_id") == Some(&target_id.to_string())
            })
            .cloned()
            .collect()
    }

    /// The `attempts`, session and client address of each entry of a target.
    fn logged(target_id: TargetId) -> Vec<(String, String, String)> {
        refusals_of(target_id)
            .iter()
            .map(|entry| {
                (
                    entry["attempts"].clone(),
                    entry["session_id"].clone(),
                    entry["client_ip"].clone(),
                )
            })
            .collect()
    }

    fn line(attempts: u64, session: u128, client_ip: &str) -> (String, String, String) {
        (
            attempts.to_string(),
            Uuid::from_u128(session).to_string(),
            client_ip.to_owned(),
        )
    }

    fn refuse(refusals: &TargetRefusals, key: Key, session: u128, client_ip: &str) {
        let (user_id, target_id, protocol) = key;
        refusals.record(
            key,
            AuditEvent::TargetAccessRefused {
                session_id: Some(Uuid::from_u128(session)),
                client_ip: Some(client_ip.into()),
                user_id,
                username: "alice".into(),
                target_id,
                target_name: "box".into(),
                protocol,
                reason: NOT_AUTHORIZED,
                attempts: 1,
            },
        );
    }

    fn new_key() -> Key {
        (
            UserId(Uuid::new_v4()),
            TargetId(Uuid::new_v4()),
            Protocol::Ssh,
        )
    }

    /// The first refusal is logged at once, the repeats in one entry when the
    /// window ends, and then the key is forgotten.
    #[tokio::test(start_paused = true)]
    async fn repeats_are_counted_into_one_closing_entry() {
        log_events();
        let refusals = TargetRefusals::default();
        let key = new_key();
        let target = key.1;
        let first = line(1, 1, "10.0.0.1");

        refuse(&refusals, key, 1, "10.0.0.1");
        assert_eq!(logged(target), [first.clone()]);
        sleep(60 * SECOND).await;
        refuse(&refusals, key, 2, "10.0.0.2");
        sleep(500 * SECOND).await;
        refuse(&refusals, key, 3, "10.0.0.3");
        sleep(39 * SECOND).await;
        assert_eq!(logged(target), [first.clone()]);

        sleep(2 * SECOND).await;
        let closing = line(2, 3, "10.0.0.3");
        assert_eq!(logged(target), [first.clone(), closing.clone()]);
        assert!(refusals.windows().is_empty());

        // A new window, in which nothing is repeated.
        refuse(&refusals, key, 4, "10.0.0.4");
        let expected = [first, closing, line(1, 4, "10.0.0.4")];
        assert_eq!(logged(target), expected);
        sleep(REFUSAL_LOG_WINDOW + SECOND).await;
        assert_eq!(logged(target), expected);
        assert!(refusals.windows().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn another_user_target_or_protocol_is_counted_apart() {
        log_events();
        let refusals = TargetRefusals::default();
        let (user, target, protocol) = new_key();
        let other_target = TargetId(Uuid::new_v4());

        refuse(&refusals, (user, target, protocol), 1, "10.0.0.1");
        refuse(
            &refusals,
            (UserId(Uuid::new_v4()), target, protocol),
            2,
            "10.0.0.2",
        );
        refuse(&refusals, (user, target, Protocol::Http), 3, "10.0.0.3");
        refuse(&refusals, (user, other_target, protocol), 4, "10.0.0.4");
        assert_eq!(
            logged(target),
            [
                line(1, 1, "10.0.0.1"),
                line(1, 2, "10.0.0.2"),
                line(1, 3, "10.0.0.3"),
            ]
        );
        assert_eq!(logged(other_target), [line(1, 4, "10.0.0.4")]);

        refuse(&refusals, (user, target, protocol), 5, "10.0.0.5");
        sleep(REFUSAL_LOG_WINDOW + SECOND).await;
        assert_eq!(logged(target).len(), 4);
        assert_eq!(logged(target).last(), Some(&line(1, 5, "10.0.0.5")));
        assert_eq!(logged(other_target).len(), 1);
    }

    /// Memory is bounded: past the limit every refusal is logged as it comes.
    #[tokio::test(start_paused = true)]
    async fn a_full_map_logs_each_refusal_directly() {
        log_events();
        let refusals = TargetRefusals::default();
        for _ in 0..MAX_REMEMBERED {
            refusals.windows().insert(new_key(), None);
        }
        let key = new_key();

        refuse(&refusals, key, 1, "10.0.0.1");
        refuse(&refusals, key, 2, "10.0.0.2");
        let expected = [line(1, 1, "10.0.0.1"), line(1, 2, "10.0.0.2")];
        assert_eq!(logged(key.1), expected);
        assert_eq!(refusals.windows().len(), MAX_REMEMBERED);
        sleep(REFUSAL_LOG_WINDOW + SECOND).await;
        assert_eq!(logged(key.1), expected);
    }

    #[cfg(feature = "sqlite")]
    mod audit {
        use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, Set};
        use warpgate_db_entities::Target as TargetEntity;
        use warpgate_db_entities::Ticket::TicketOrigin;

        use super::*;
        use crate::approvals::tests::delivery::test_services;
        use crate::approvals::tests::{set_role_revoked, ticket_with_the_users_role};

        async fn migrated_db() -> DatabaseConnection {
            warpgate_db_entities::Parameters::set_config_migration_values(
                warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
            );
            let db = Database::connect("sqlite::memory:").await.unwrap();
            warpgate_db_migrations::migrate_database(&db).await.unwrap();
            db
        }

        fn origin(session_id: UserSessionId) -> RequestOrigin {
            RequestOrigin {
                session_id: Some(session_id),
                client_ip: Some("10.1.2.3".into()),
            }
        }

        /// An allowed target and an unknown name write nothing; a refused
        /// target writes one entry per protocol, however often it is asked for.
        #[tokio::test]
        async fn only_an_existing_refused_target_is_audited() {
            log_events();
            let db = migrated_db().await;
            let services = test_services(&db).await;
            let (_, user_id, target_id, role_id) =
                ticket_with_the_users_role(&db, TicketOrigin::AdminIssued).await;
            TargetEntity::ActiveModel {
                id: Set(target_id),
                options: Set(serde_json::json!({"ssh": {
                    "host": "h",
                    "port": 22,
                    "username": "u",
                    "auth": {"kind": "publickey"},
                }})),
                ..Default::default()
            }
            .update(&db)
            .await
            .unwrap();
            let target_name = format!("target-{target_id}");
            let identity = |protocol| {
                AuthorizedIdentity::for_authenticated_session(
                    AuthStateUserInfo {
                        id: user_id,
                        username: "alice".into(),
                    },
                    protocol,
                )
            };
            let session = UserSessionId(Uuid::new_v4());
            let asked = async |protocol, name: &str, session| {
                services
                    .authorize_target_by_name(&identity(protocol), name, origin(session))
                    .await
                    .unwrap()
                    .is_some()
            };

            assert!(asked(Protocol::Ssh, &target_name, session).await);
            assert!(refusals_of(target_id).is_empty());

            set_role_revoked(&db, user_id, role_id, true).await;
            for _ in 0..3 {
                assert!(!asked(Protocol::Ssh, &target_name, session).await);
            }
            let refused = refusals_of(target_id);
            assert_eq!(refused.len(), 1, "{refused:?}");
            assert_eq!(refused[0].get("target_name"), Some(&target_name));
            assert_eq!(refused[0].get("session_id"), Some(&session.to_string()));
            assert_eq!(refused[0].get("attempts").map(String::as_str), Some("1"));

            let unknown = format!("unknown-{}", Uuid::new_v4());
            assert!(!asked(Protocol::Ssh, &unknown, session).await);
            assert!(
                !log_events()
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|values| values.values().any(|value| value.contains(&unknown)))
            );

            // Another protocol is counted apart, whatever the session.
            for _ in 0..3 {
                let session = UserSessionId(Uuid::new_v4());
                assert!(!asked(Protocol::Kubernetes, &target_name, session).await);
            }
            assert_eq!(refusals_of(target_id).len(), 2);
        }
    }
}
