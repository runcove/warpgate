//! The audit entry for a signed-in user who asked for an existing target they
//! may not use, and the limit on how often it is written.
//!
//! One page load is many requests, and clients retry, so a node writes at most
//! one entry per user session and target in [`REFUSAL_LOG_WINDOW`]. A name that
//! matches no target writes nothing.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{Protocol, Target, TargetId, UserId, UserSessionId, WarpgateError};

use crate::logging::AuditEvent;
use crate::{
    AuthorizedIdentity, ConfigProvider, Services, TargetAuthorization, authorize_for_target,
};

/// At most one refusal is logged per user session and target in this window.
pub const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(10 * 60);

/// How many logged refusals a node remembers. Past it the oldest is forgotten,
/// so its next refusal is logged early rather than not at all.
const MAX_REMEMBERED: usize = 10_000;

/// The `reason` of every entry: none of the user's roles gives the target.
const NOT_AUTHORIZED: &str = "not authorized";

/// Where a request for a target came from.
pub struct RequestOrigin {
    /// `None` for a request made with an API token
    pub session_id: Option<UserSessionId>,
    pub client_ip: Option<String>,
}

type Key = (Option<UserSessionId>, UserId, TargetId);

#[derive(Default)]
struct Logged {
    keys: HashSet<Key>,
    /// The same keys, oldest first, with when each was logged.
    by_age: VecDeque<(Instant, Key)>,
}

impl Logged {
    fn forget_oldest(&mut self) {
        if let Some((_, key)) = self.by_age.pop_front() {
            self.keys.remove(&key);
        }
    }
}

/// The refusals this node has logged lately.
#[derive(Clone, Default)]
pub struct TargetRefusals {
    logged: Arc<Mutex<Logged>>,
}

impl TargetRefusals {
    /// Whether a refusal of `key` should be logged at `now`; records it if so.
    fn due_at(&self, key: Key, now: Instant) -> bool {
        let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        while logged
            .by_age
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= REFUSAL_LOG_WINDOW)
        {
            logged.forget_oldest();
        }
        if !logged.keys.insert(key) {
            return false;
        }
        if logged.by_age.len() >= MAX_REMEMBERED {
            logged.forget_oldest();
        }
        logged.by_age.push_back((now, key));
        true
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

    /// Writes the audit entry for a refused target, unless one was written for
    /// the same user session and target within [`REFUSAL_LOG_WINDOW`].
    pub fn audit_target_refused(
        &self,
        user: &AuthStateUserInfo,
        protocol: Protocol,
        target_id: TargetId,
        target_name: &str,
        origin: RequestOrigin,
    ) {
        // A refused Kubernetes request ends its session, so each request of one
        // `kubectl` command has another: those count per user and target.
        let session = origin
            .session_id
            .filter(|_| protocol != Protocol::Kubernetes);
        if !self
            .target_refusals
            .due_at((session, user.id, target_id), Instant::now())
        {
            return;
        }
        AuditEvent::TargetAccessRefused {
            session_id: origin.session_id.map(|id| id.0),
            client_ip: origin.client_ip,
            user_id: user.id,
            username: user.username.clone(),
            target_id,
            target_name: target_name.to_owned(),
            protocol,
            reason: NOT_AUTHORIZED,
        }
        .emit();
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn key(session: u128, target: u128) -> Key {
        (
            Some(UserSessionId(Uuid::from_u128(session))),
            UserId(Uuid::from_u128(1)),
            TargetId(Uuid::from_u128(target)),
        )
    }

    /// One entry per window for a user session and target, and again after.
    #[test]
    fn a_refusal_is_due_once_per_window() {
        let refusals = TargetRefusals::default();
        let t0 = Instant::now();
        let step = Duration::from_secs;
        assert!(refusals.due_at(key(1, 1), t0));
        assert!(!refusals.due_at(key(1, 1), t0 + step(1)));
        assert!(!refusals.due_at(key(1, 1), t0 + step(599)));
        // Another session, or another target, has its own window.
        assert!(refusals.due_at(key(2, 1), t0 + step(1)));
        assert!(refusals.due_at(key(1, 2), t0 + step(1)));
        // The window is from the logged one, not the last refusal.
        assert!(refusals.due_at(key(1, 1), t0 + step(600)));
        assert!(!refusals.due_at(key(1, 1), t0 + step(601)));
    }

    /// Memory is bounded: past the limit the oldest refusal is forgotten.
    #[test]
    fn only_so_many_refusals_are_remembered() {
        let refusals = TargetRefusals::default();
        let now = Instant::now();
        for n in 0..=MAX_REMEMBERED as u128 {
            assert!(refusals.due_at(key(n, 1), now));
        }
        {
            let logged = refusals.logged.lock().unwrap();
            assert_eq!(logged.keys.len(), MAX_REMEMBERED);
            assert_eq!(logged.by_age.len(), MAX_REMEMBERED);
        }
        assert!(!refusals.due_at(key(1, 1), now));
        assert!(refusals.due_at(key(0, 1), now));
    }

    #[cfg(feature = "sqlite")]
    mod audit {
        use std::collections::HashMap;

        use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, Set};
        use warpgate_db_entities::Target as TargetEntity;
        use warpgate_db_entities::Ticket::TicketOrigin;

        use super::*;
        use crate::approvals::tests::delivery::test_services;
        use crate::approvals::tests::{set_role_revoked, ticket_with_the_users_role};
        use crate::recordings::test_support::log_events;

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
        /// target writes one entry per session, however often it is asked for.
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

            let unknown = format!("unknown-{}", Uuid::new_v4());
            assert!(!asked(Protocol::Ssh, &unknown, session).await);
            assert!(
                !log_events()
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|values| values.values().any(|value| value.contains(&unknown)))
            );

            // Each refused Kubernetes request has a session of its own.
            for _ in 0..3 {
                let session = UserSessionId(Uuid::new_v4());
                assert!(!asked(Protocol::Kubernetes, &target_name, session).await);
            }
            assert_eq!(refusals_of(target_id).len(), 2);
        }
    }
}
