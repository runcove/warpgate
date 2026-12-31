pub mod audit;
pub mod export;
pub mod reconcile;
pub mod roles;
pub mod ssh_client_keys;
pub mod sync;
pub mod target_groups;
pub mod targets;

use std::collections::HashMap;
use std::hash::Hash;

use sea_orm::prelude::Expr;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect, TryGetable,
};
use warpgate_common::{
    InvalidPathEntry, InvalidSignOutReturn, ProviderId, RowId, UserSessionId, WarpgateError,
};
use warpgate_resources::ResourceKind;

use crate::db::is_unique_violation;

#[derive(Debug, thiserror::Error)]
pub enum ResourceError {
    #[error("name is empty")]
    EmptyName,
    #[error("name already taken")]
    NameTaken,
    #[error("not found")]
    NotFound,
    #[error("a target's protocol cannot be changed after creation")]
    ProtocolChange,
    #[error("header names starting with `x-warpgate-` are reserved")]
    ReservedHeader,
    #[error("a public target cannot take one websocket at a time: anyone could take its only slot")]
    PublicSingleWebsocket,
    #[error("{0}")]
    InvalidPathEntry(#[from] InvalidPathEntry),
    #[error("{0}")]
    InvalidSignOutReturn(#[from] InvalidSignOutReturn),
    #[error("the role is already assigned")]
    RoleAlreadyAssigned,
    #[error("managed by {}", .0.label())]
    OwnedBy(ProviderId),
    #[error("created by hand; a provider may not change it")]
    Manual,
    #[error("this key is already stored")]
    KeyTaken,
    #[error("at least one SSH client key must remain")]
    LastClientKey,

    #[error(transparent)]
    Other(#[from] WarpgateError),
}

impl From<DbErr> for ResourceError {
    fn from(err: DbErr) -> Self {
        Self::Other(err.into())
    }
}

impl From<ResourceError> for WarpgateError {
    fn from(err: ResourceError) -> Self {
        match err {
            ResourceError::Other(err) => err,
            ResourceError::NameTaken => Self::NameTaken,
            err => Self::Other(Box::new(err)),
        }
    }
}

/// Who is writing. Only a row's owner may change it: an admin for a row
/// created by hand, the owning provider for a reconciled one. The admin API
/// writes as [`Actor::Admin`], so a provider's rows are read-only there until
/// an admin releases them. A provider writes only through
/// [`reconcile::apply`], and takes over a hand-made row only when the
/// resource sets `metadata.adopt_existing`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Admin,
    Provider(ProviderId),
}

impl Actor {
    fn may_write(self, owner: Option<ProviderId>) -> Result<(), ResourceError> {
        match (owner, self) {
            (None, Self::Admin) => Ok(()),
            (None, Self::Provider(_)) => Err(ResourceError::Manual),
            (Some(owner), Self::Provider(me)) if owner == me => Ok(()),
            (Some(owner), _) => Err(ResourceError::OwnedBy(owner)),
        }
    }

    const fn provider_id(self) -> Option<ProviderId> {
        match self {
            Self::Admin => None,
            Self::Provider(id) => Some(id),
        }
    }
}

/// Open sessions admitted by rows that a delete removed. Closing them needs the
/// session registry and cluster peers, so the caller does it once the delete has
/// committed, with [`crate::Services::close_admitted_sessions`].
#[derive(Debug)]
#[must_use]
pub struct AdmittedSessions(pub Vec<UserSessionId>);

/// A table whose rows a provider can own
pub trait OwnedEntity: EntityTrait {
    type Id: RowId + Into<sea_orm::Value>;
    const KIND: ResourceKind;
    const ID: Self::Column;
    const NAME: Self::Column;
    const PROVIDER: Self::Column;
}

async fn names_of<E: OwnedEntity, C: ConnectionTrait>(
    db: &C,
    ids: Vec<E::Id>,
) -> Result<HashMap<E::Id, String>, DbErr>
where
    E::Id: TryGetable + Hash + Eq,
{
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let names = E::find()
        .select_only()
        .columns([E::ID, E::NAME])
        .filter(E::ID.is_in(ids))
        .into_tuple()
        .all(db)
        .await?;
    Ok(names.into_iter().collect())
}

/// Sets a row's owner and nothing else. This is the only write that skips
/// [`Actor::may_write`]. The reconciler assigns a row to a provider only for
/// a resource that sets `metadata.adopt_existing`.
pub(crate) async fn set_owner<E: OwnedEntity, C: ConnectionTrait>(
    db: &C,
    id: E::Id,
    owner: Option<ProviderId>,
) -> Result<(), ResourceError> {
    E::update_many()
        .col_expr(E::PROVIDER, Expr::value(owner))
        .filter(E::ID.eq(id))
        .exec(db)
        .await?;
    Ok(())
}

/// Clears a row's provider, which makes the row editable by hand again.
/// Returns the previous provider, or `None` if the row is gone or had none.
pub async fn release<E: OwnedEntity, C: ConnectionTrait>(
    db: &C,
    id: E::Id,
) -> Result<Option<ProviderId>, ResourceError> {
    let owner: Option<Option<ProviderId>> = E::find()
        .select_only()
        .column(E::PROVIDER)
        .filter(E::ID.eq(id))
        .into_tuple()
        .one(db)
        .await?;
    let Some(Some(owner)) = owner else {
        return Ok(None);
    };
    set_owner::<E, C>(db, id, None).await?;
    Ok(Some(owner))
}

const fn check_name(name: &str) -> Result<(), ResourceError> {
    if name.is_empty() {
        return Err(ResourceError::EmptyName);
    }
    Ok(())
}

fn name_taken(err: DbErr) -> ResourceError {
    if is_unique_violation(&err) {
        ResourceError::NameTaken
    } else {
        err.into()
    }
}

#[cfg(all(test, feature = "sqlite"))]
pub(crate) mod tests {
    use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, EntityTrait, Set};
    use serde_json::json;
    use uuid::Uuid;
    use warpgate_common::{ProviderId, RoleId, TargetGroupId, TargetId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::{KnownHost, Target, TargetRoleAssignment};
    use warpgate_db_migrations::migrate_database;

    use super::roles::RoleDataRequest;
    use super::target_groups::TargetGroupDataRequest;
    use super::targets::TargetDataRequest;
    use super::*;

    pub(crate) async fn db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    pub(crate) fn target(name: &str, options: serde_json::Value) -> TargetDataRequest {
        TargetDataRequest {
            name: name.into(),
            description: None,
            options: serde_json::from_value(options).unwrap(),
            rate_limit_bytes_per_second: Some(1000),
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
        }
    }

    fn ssh(name: &str) -> TargetDataRequest {
        target(name, json!({"ssh": {"host": "h"}}))
    }

    fn role(name: &str, is_default: Option<bool>) -> RoleDataRequest {
        RoleDataRequest {
            name: name.into(),
            description: None,
            is_default,
        }
    }

    async fn assignments(db: &DatabaseConnection) -> usize {
        TargetRoleAssignment::Entity::find()
            .all(db)
            .await
            .unwrap()
            .len()
    }

    /// A migrated on-disk database in WAL mode, as in production, with a busy
    /// timeout far longer than any wait in these tests so they wait rather than
    /// flake. In-memory SQLite has no write lock to contend for.
    async fn file_db() -> (DatabaseConnection, tempfile::TempDir) {
        use sea_orm::SqlxSqliteConnector;
        use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("db.sqlite3"))
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(30));
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        migrate_database(&db).await.unwrap();
        (db, dir)
    }

    /// Runs `work` while another connection holds the database's write lock,
    /// releases the lock after a pause, and checks that `work` waited for it.
    ///
    /// This proves a delete takes the write lock before it reads. A transaction
    /// that reads first and then writes cannot wait for the writer: SQLite fails
    /// the upgrade at once with "database is locked", whatever the busy timeout,
    /// so `work` would finish early with an error instead of staying pending
    /// until the lock is released.
    async fn waits_for_the_write_lock<F>(db: &DatabaseConnection, work: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut holder = db.get_sqlite_connection_pool().acquire().await.unwrap();
        sea_orm::sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *holder)
            .await
            .unwrap();

        let task = tokio::spawn(work);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !task.is_finished(),
            "the delete must wait for the write lock"
        );

        sea_orm::sqlx::query("COMMIT")
            .execute(&mut *holder)
            .await
            .unwrap();
        task.await.unwrap();
    }

    /// Whether the host key of `shared.example:22` is still known after one of
    /// two targets, the one at that address, is deleted.
    async fn host_key_survives_with_sibling_at(host: &str, port: u16) -> bool {
        let db = db().await;
        let at = |name, host: &str, port: u16| {
            target(name, json!({"ssh": {"host": host, "port": port}}))
        };
        let deleted = targets::create(&db, Actor::Admin, &at("a", "shared.example", 22))
            .await
            .unwrap()
            .skip_audit();
        targets::create(&db, Actor::Admin, &at("b", host, port))
            .await
            .unwrap()
            .skip_audit();
        KnownHost::ActiveModel {
            id: Set(Uuid::new_v4()),
            host: Set("shared.example".into()),
            port: Set(22),
            key_type: Set("ssh-ed25519".into()),
            key_base64: Set("AAAA".into()),
        }
        .insert(&db)
        .await
        .unwrap();

        let _ = targets::delete(&db, Actor::Admin, deleted.id)
            .await
            .unwrap();
        !KnownHost::Entity::find().all(&db).await.unwrap().is_empty()
    }

    #[tokio::test]
    async fn deleting_an_ssh_target_keeps_the_host_key_a_sibling_still_uses() {
        assert!(host_key_survives_with_sibling_at("shared.example", 22).await);
    }

    #[tokio::test]
    async fn deleting_an_ssh_target_drops_the_host_key_nobody_else_uses() {
        // A sibling on another port or host does not share the host key.
        assert!(!host_key_survives_with_sibling_at("shared.example", 2222).await);
        assert!(!host_key_survives_with_sibling_at("other.example", 22).await);
    }

    #[tokio::test]
    async fn deleting_an_ssh_target_drops_the_host_key_beside_another_spelling() {
        // The sibling does not use this key: a key belongs to one spelling.
        assert!(!host_key_survives_with_sibling_at("Shared.Example.", 22).await);
    }

    #[tokio::test]
    async fn deleting_the_ssh_targets_of_every_spelling_leaves_no_host_key() {
        let db = db().await;
        let mut ids = vec![];
        for host in ["vm-1", "VM-1"] {
            let request = target(host, json!({"ssh": {"host": host, "port": 22}}));
            let created = targets::create(&db, Actor::Admin, &request).await.unwrap();
            ids.push(created.skip_audit().id);
        }
        KnownHost::ActiveModel {
            id: Set(Uuid::new_v4()),
            host: Set("vm-1".into()),
            port: Set(22),
            key_type: Set("ssh-ed25519".into()),
            key_base64: Set("AAAA".into()),
        }
        .insert(&db)
        .await
        .unwrap();

        for id in ids {
            let _ = targets::delete(&db, Actor::Admin, id).await.unwrap();
        }

        assert!(KnownHost::Entity::find().all(&db).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn deleting_an_ssh_target_drops_the_key_of_its_own_spelling_only() {
        let db = db().await;
        // Finds text in any letter case, as MySQL does by default.
        known_hosts_in_any_case(&db).await;
        let own = target("a", json!({"ssh": {"host": "VM-1", "port": 22}}));
        let own = targets::create(&db, Actor::Admin, &own)
            .await
            .unwrap()
            .skip_audit();
        for host in ["VM-1", "vm-1"] {
            KnownHost::ActiveModel {
                id: Set(Uuid::new_v4()),
                host: Set(host.into()),
                port: Set(22),
                key_type: Set("ssh-ed25519".into()),
                key_base64: Set("AAAA".into()),
            }
            .insert(&db)
            .await
            .unwrap();
        }

        let _ = targets::delete(&db, Actor::Admin, own.id).await.unwrap();

        let left = KnownHost::Entity::find().all(&db).await.unwrap();
        let left: Vec<_> = left.iter().map(|known| known.host.as_str()).collect();
        assert_eq!(left, ["vm-1"]);
    }

    async fn known_hosts_in_any_case(db: &DatabaseConnection) {
        db.execute_unprepared("DROP TABLE known_hosts")
            .await
            .unwrap();
        db.execute_unprepared(
            "CREATE TABLE known_hosts (id uuid_text PRIMARY KEY, \
             host varchar NOT NULL COLLATE NOCASE, port integer NOT NULL, \
             key_type varchar NOT NULL, key_base64 text NOT NULL)",
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn deleting_a_target_waits_for_the_write_lock() {
        let (db, _dir) = file_db().await;
        let web = targets::create(&db, Actor::Admin, &ssh("web"))
            .await
            .unwrap()
            .skip_audit();

        let deleting = db.clone();
        let id = web.id;
        waits_for_the_write_lock(&db, async move {
            let _ = targets::delete(&deleting, Actor::Admin, id).await.unwrap();
        })
        .await;

        assert!(
            Target::Entity::find_by_id(web.id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn deleting_a_role_waits_for_the_write_lock() {
        let (db, _dir) = file_db().await;
        let dba = roles::create(&db, Actor::Admin, &role("dba", None))
            .await
            .unwrap()
            .skip_audit();

        let deleting = db.clone();
        let id = dba.id;
        waits_for_the_write_lock(&db, async move {
            let _ = roles::delete(&deleting, Actor::Admin, id).await.unwrap();
        })
        .await;

        assert!(
            warpgate_db_entities::Role::Entity::find_by_id(dba.id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn deleting_a_group_waits_for_the_write_lock() {
        let (db, _dir) = file_db().await;
        let group = TargetGroupDataRequest {
            name: "prod".into(),
            description: None,
            color: None,
        };
        let prod = target_groups::create(&db, Actor::Admin, &group)
            .await
            .unwrap()
            .skip_audit();

        let deleting = db.clone();
        let id = prod.id;
        waits_for_the_write_lock(&db, async move {
            let _ = target_groups::delete(&deleting, Actor::Admin, id)
                .await
                .unwrap();
        })
        .await;

        assert!(
            warpgate_db_entities::TargetGroup::Entity::find_by_id(prod.id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn deleting_a_missing_target_role_or_group_is_not_found() {
        let (db, _dir) = file_db().await;

        let result = targets::delete(&db, Actor::Admin, TargetId(Uuid::new_v4())).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));
        let result = roles::delete(&db, Actor::Admin, RoleId(Uuid::new_v4())).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));
        let result = target_groups::delete(&db, Actor::Admin, TargetGroupId(Uuid::new_v4())).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));
    }

    #[tokio::test]
    async fn targets() {
        let db = db().await;
        let web = targets::create(&db, Actor::Admin, &ssh("web"))
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(web.rate_limit_bytes_per_second, Some(1000));

        let result = targets::create(&db, Actor::Admin, &ssh("web")).await;
        assert!(matches!(result, Err(ResourceError::NameTaken)));
        let result = targets::create(&db, Actor::Admin, &ssh("")).await;
        assert!(matches!(result, Err(ResourceError::EmptyName)));
        let http = target("web", json!({"http": {"url": "https://web"}}));
        let result = targets::update(&db, Actor::Admin, web.id, &http).await;
        assert!(matches!(result, Err(ResourceError::ProtocolChange)));
        let result =
            targets::update(&db, Actor::Admin, TargetId(Uuid::new_v4()), &ssh("other")).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));

        let dba = roles::create(&db, Actor::Admin, &role("dba", None))
            .await
            .unwrap()
            .skip_audit();
        let _ = targets::add_role(&db, Actor::Admin, web.id, dba.id)
            .await
            .unwrap();
        let result = targets::add_role(&db, Actor::Admin, web.id, dba.id).await;
        assert!(matches!(result, Err(ResourceError::RoleAlreadyAssigned)));

        let (_, admitted) = targets::delete(&db, Actor::Admin, web.id).await.unwrap();
        assert!(admitted.0.is_empty());
        assert_eq!(assignments(&db).await, 0);
        let result = targets::delete(&db, Actor::Admin, web.id).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));
    }

    #[tokio::test]
    async fn a_bad_path_entry_is_refused_on_create_and_update() {
        let db = db().await;
        let http = |option: &str, entry: &str| {
            target(
                "desktop",
                json!({"http": {"url": "http://desktop", option: [entry]}}),
            )
        };
        let good = http("path_allowlist", "/client.js");
        let created = targets::create(&db, Actor::Admin, &good)
            .await
            .unwrap()
            .skip_audit();

        for option in ["path_allowlist", "websocket_paths"] {
            let bad = http(option, "//ws");
            let refused = |result| match result {
                Err(ResourceError::InvalidPathEntry(refusal)) => refusal.option == option,
                _ => false,
            };
            assert!(refused(
                targets::create(&db, Actor::Admin, &bad).await.map(|_| ())
            ));
            assert!(refused(
                targets::update(&db, Actor::Admin, created.id, &bad)
                    .await
                    .map(|_| ())
            ));
        }
    }

    #[tokio::test]
    async fn a_bad_sign_out_return_is_refused_on_create_and_update() {
        let db = db().await;
        let http = |path: &str| {
            target(
                "app",
                json!({"http": {"url": "http://app", "sign_out_return": path}}),
            )
        };
        let created = targets::create(&db, Actor::Admin, &http("/signed-out"))
            .await
            .unwrap()
            .skip_audit();
        let bad = http("//elsewhere.example.com");
        assert!(matches!(
            targets::create(&db, Actor::Admin, &bad).await.map(|_| ()),
            Err(ResourceError::InvalidSignOutReturn(_))
        ));
        assert!(matches!(
            targets::update(&db, Actor::Admin, created.id, &bad)
                .await
                .map(|_| ()),
            Err(ResourceError::InvalidSignOutReturn(_))
        ));
    }

    /// Any visitor could take the one websocket of a public target, and an
    /// anonymous one has no user to hold it under.
    #[tokio::test]
    async fn a_public_target_with_a_single_websocket_is_refused_on_create_and_update() {
        let db = db().await;
        let http = |public: bool, single_websocket: bool| {
            target(
                "app",
                json!({"http": {
                    "url": "http://app",
                    "public": public,
                    "single_websocket": single_websocket,
                }}),
            )
        };
        let bad = http(true, true);
        assert!(matches!(
            targets::create(&db, Actor::Admin, &bad).await.map(|_| ()),
            Err(ResourceError::PublicSingleWebsocket)
        ));
        let created = targets::create(&db, Actor::Admin, &http(true, false))
            .await
            .unwrap()
            .skip_audit();
        assert!(matches!(
            targets::update(&db, Actor::Admin, created.id, &bad)
                .await
                .map(|_| ()),
            Err(ResourceError::PublicSingleWebsocket)
        ));
        targets::update(&db, Actor::Admin, created.id, &http(false, true))
            .await
            .unwrap()
            .skip_audit();
    }

    /// The check is here, not in the admin API, so that a provider's targets
    /// cannot replace Warpgate's identity headers either.
    #[tokio::test]
    async fn a_reserved_header_is_refused_on_create_and_update() {
        let db = db().await;
        let http = |header: &str| {
            target(
                "app",
                json!({"http": {"url": "http://app", "headers": {header: "v"}}}),
            )
        };
        let created = targets::create(&db, Actor::Admin, &http("x-other"))
            .await
            .unwrap()
            .skip_audit();
        let bad = http("X-Warpgate-Username");
        assert!(matches!(
            targets::create(&db, Actor::Admin, &bad).await.map(|_| ()),
            Err(ResourceError::ReservedHeader)
        ));
        assert!(matches!(
            targets::update(&db, Actor::Admin, created.id, &bad)
                .await
                .map(|_| ()),
            Err(ResourceError::ReservedHeader)
        ));
    }

    #[tokio::test]
    async fn roles() {
        let db = db().await;
        let dba = roles::create(&db, Actor::Admin, &role("dba", Some(true)))
            .await
            .unwrap()
            .skip_audit();
        let result = roles::create(&db, Actor::Admin, &role("dba", None)).await;
        assert!(matches!(result, Err(ResourceError::NameTaken)));

        let ops = roles::create(&db, Actor::Admin, &role("ops", None))
            .await
            .unwrap()
            .skip_audit();
        assert!(!ops.is_default);
        let result = roles::update(&db, Actor::Admin, ops.id, &role("dba", None)).await;
        assert!(matches!(result, Err(ResourceError::NameTaken)));

        let renamed = roles::update(&db, Actor::Admin, dba.id, &role("dbas", None))
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(renamed.name, "dbas");
        assert!(renamed.is_default, "an omitted is_default stays as it was");

        let web = targets::create(&db, Actor::Admin, &ssh("web"))
            .await
            .unwrap()
            .skip_audit();
        let _ = targets::add_role(&db, Actor::Admin, web.id, dba.id)
            .await
            .unwrap();
        let _ = roles::delete(&db, Actor::Admin, dba.id).await.unwrap();
        assert_eq!(assignments(&db).await, 0);
        let result = targets::remove_role(&db, Actor::Admin, web.id, dba.id).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));
    }

    #[tokio::test]
    async fn deleting_a_group_ungroups_its_targets() {
        let db = db().await;
        let group = TargetGroupDataRequest {
            name: "prod".into(),
            description: None,
            color: None,
        };
        let prod = target_groups::create(&db, Actor::Admin, &group)
            .await
            .unwrap()
            .skip_audit();
        let mut web = ssh("web");
        web.group_id = Some(prod.id);
        let web = targets::create(&db, Actor::Admin, &web)
            .await
            .unwrap()
            .skip_audit();

        let _ = target_groups::delete(&db, Actor::Admin, prod.id)
            .await
            .unwrap();
        let web = Target::Entity::find_by_id(web.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(web.group_id, None);
    }

    #[tokio::test]
    async fn provider_rows_are_read_only_for_everyone_else() {
        let db = db().await;
        let gitops = Actor::Provider(ProviderId::GITOPS);
        let other = Actor::Provider(ProviderId(Uuid::new_v4()));

        let web = targets::create(&db, gitops, &ssh("web"))
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(web.provider, Some(ProviderId::GITOPS));
        let dba = roles::create(&db, gitops, &role("dba", None))
            .await
            .unwrap()
            .skip_audit();
        let prod = target_groups::create(
            &db,
            gitops,
            &TargetGroupDataRequest {
                name: "prod".into(),
                description: None,
                color: None,
            },
        )
        .await
        .unwrap()
        .skip_audit();

        fn owned<T: std::fmt::Debug>(r: Result<T, ResourceError>) {
            assert!(
                matches!(r, Err(ResourceError::OwnedBy(ProviderId::GITOPS))),
                "{r:?}"
            );
        }
        for actor in [Actor::Admin, other] {
            owned(targets::update(&db, actor, web.id, &ssh("web")).await);
            owned(targets::delete(&db, actor, web.id).await);
            owned(targets::add_role(&db, actor, web.id, dba.id).await);
            owned(targets::remove_role(&db, actor, web.id, dba.id).await);
            owned(roles::update(&db, actor, dba.id, &role("dba", None)).await);
            owned(roles::delete(&db, actor, dba.id).await);
            owned(target_groups::delete(&db, actor, prod.id).await);
        }

        let _ = targets::add_role(&db, gitops, web.id, dba.id)
            .await
            .unwrap();
        targets::update(&db, gitops, web.id, &ssh("web2"))
            .await
            .unwrap()
            .skip_audit();
        let (_, admitted) = targets::delete(&db, gitops, web.id).await.unwrap();
        assert!(admitted.0.is_empty());

        // A row created by hand is never a provider's to change
        let manual = targets::create(&db, Actor::Admin, &ssh("manual"))
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(manual.provider, None);
        for result in [
            targets::update(&db, gitops, manual.id, &ssh("manual"))
                .await
                .map(|_| ()),
            targets::delete(&db, gitops, manual.id).await.map(|_| ()),
            targets::add_role(&db, gitops, manual.id, dba.id)
                .await
                .map(|_| ()),
        ] {
            assert!(matches!(result, Err(ResourceError::Manual)), "{result:?}");
        }
        targets::update(&db, Actor::Admin, manual.id, &ssh("manual"))
            .await
            .unwrap()
            .skip_audit();
    }
}
