//! Databases and services for this crate's tests.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, EntityTrait, Set};
use tokio::sync::Mutex;
use uuid::Uuid;
use warpgate_common::{
    GlobalParams, PostQuantumPolicy, TargetId, UserId, UserSessionId, WarpgateConfig,
    WarpgateConfigStore,
};
use warpgate_core::cluster::Cluster;
use warpgate_core::login_protection::LoginProtectionService;
use warpgate_core::rate_limiting::RateLimiterRegistry;
use warpgate_core::recordings::SessionRecordings;
use warpgate_core::recordings::test_support::log_events;
use warpgate_core::{
    ApprovalRequestSink, AuthStateStore, CachedParameter, DatabaseConfigProvider,
    SecretBackendRegistry, Services, State,
};

/// A migrated in-memory database.
pub async fn memory_db() -> DatabaseConnection {
    warpgate_db_entities::Parameters::set_config_migration_values(
        warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
    );
    let db = Database::connect("sqlite::memory:").await.unwrap();
    warpgate_db_migrations::migrate_database(&db).await.unwrap();
    db
}

/// An on-disk database removed on drop. Lock contention needs a real file
/// in WAL mode, as in production: in-memory SQLite has neither.
pub struct TempDb(PathBuf);

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut path = self.0.clone().into_os_string();
            path.push(suffix);
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A migrated on-disk database, connected the way `warpgate_core::db` does:
/// WAL, with the given busy timeout (production uses 30 s).
pub async fn file_db(busy_timeout: Duration) -> (DatabaseConnection, TempDb) {
    use sea_orm::SqlxSqliteConnector;
    use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

    warpgate_db_entities::Parameters::set_config_migration_values(
        warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
    );
    let path = std::env::temp_dir().join(format!("warpgate-test-{}.db", Uuid::new_v4()));
    let temp = TempDb(path.clone());
    let options = SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(busy_timeout);
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .unwrap();
    let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
    warpgate_db_migrations::migrate_database(&db).await.unwrap();
    (db, temp)
}

/// Holds the database's write lock from another connection for `hold`,
/// as a concurrent request's write would. Returns once the lock is held.
pub async fn hold_write_lock(
    db: &DatabaseConnection,
    hold: Duration,
) -> tokio::task::JoinHandle<()> {
    let mut conn = db.get_sqlite_connection_pool().acquire().await.unwrap();
    sea_orm::sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *conn)
        .await
        .unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(hold).await;
        sea_orm::sqlx::query("COMMIT")
            .execute(&mut *conn)
            .await
            .unwrap();
    })
}

pub const HOLD: Duration = Duration::from_millis(500);

/// A user with no credentials and no roles, unless `id` is already taken.
pub async fn insert_user(db: &DatabaseConnection, id: UserId, username: &str) {
    if warpgate_db_entities::User::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .is_some()
    {
        return;
    }
    warpgate_db_entities::User::ActiveModel {
        id: Set(id),
        username: Set(username.into()),
        description: Set(String::new()),
        credential_policy: Set(serde_json::json!({})),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        creator_user_id: Set(None),
        allowed_ip_ranges: Set(serde_json::Value::Null),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
}

/// An HTTP target served on `external_host` only.
pub async fn insert_bound_target(db: &DatabaseConnection, external_host: &str) -> TargetId {
    insert_http_target(db, serde_json::json!({"external_host": external_host})).await
}

/// An HTTP target with the given options beside its URL.
pub async fn insert_http_target(
    db: &DatabaseConnection,
    mut options: serde_json::Value,
) -> TargetId {
    options["url"] = "http://h".into();
    let id = TargetId(Uuid::new_v4());
    warpgate_db_entities::Target::ActiveModel {
        id: Set(id),
        name: Set(format!("target-{id}")),
        description: Set(String::new()),
        kind: Set(warpgate_db_entities::Target::TargetKind::Http),
        options: Set(serde_json::json!({ "http": options })),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        ticket_max_uses: Set(None),
        require_approval: Set(false),
        provider: Set(None),
        creator_user_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

/// An open HTTP user session of `user_id`.
pub async fn insert_open_user_session(db: &DatabaseConnection, user_id: UserId) -> UserSessionId {
    let id = UserSessionId(Uuid::new_v4());
    warpgate_db_entities::UserSession::ActiveModel {
        id: Set(id),
        username: Set(Some("user".into())),
        user_id: Set(Some(user_id)),
        remote_address: Set("127.0.0.1:443".into()),
        started: Set(time::OffsetDateTime::now_utc()),
        ended: Set(None),
        protocol: Set("HTTP".into()),
        node_id: Set(None),
        auth_state_node_id: Set(None),
        opened_from: Set(None),
        closed: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

/// Whether the user session `id` is still open.
pub async fn user_session_open(db: &DatabaseConnection, id: UserSessionId) -> bool {
    warpgate_db_entities::UserSession::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .is_some_and(|row| row.ended.is_none())
}

/// Whether a browser session is stored under the `name=id` cookie pair.
pub async fn browser_session_stored(db: &DatabaseConnection, cookie: &str) -> bool {
    let (_, id) = cookie.split_once('=').unwrap();
    warpgate_db_entities::HttpSession::Entity::find_by_id(id.to_owned())
        .one(db)
        .await
        .unwrap()
        .is_some()
}

/// The audit entries of refusals of `target_id`, oldest first.
pub fn target_refusals(target_id: TargetId) -> Vec<HashMap<&'static str, String>> {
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

/// The services a node runs with, over `db`.
pub async fn services(db: DatabaseConnection) -> Services {
    // Before anything is logged: a callsite first reached with no subscriber
    // is never seen by one installed later.
    log_events();
    let params = GlobalParams::new(PathBuf::from("/warpgate.yaml"), false).unwrap();
    let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
    let cluster = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
    let post_quantum_policy = Arc::new(CachedParameter::new(db.clone(), |_| {
        Box::pin(async { Ok(PostQuantumPolicy::default()) })
    }));
    Services {
        db: db.clone(),
        recordings: Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id)),
        config: Arc::new(Mutex::new(WarpgateConfig {
            store: WarpgateConfigStore::default(),
        })),
        state: State::new(
            &db,
            &rate_limiter_registry,
            cluster.node_id,
            post_quantum_policy.clone(),
        ),
        cluster: cluster.clone(),
        rate_limiter_registry,
        config_provider: Arc::new(
            DatabaseConfigProvider::new(&db, post_quantum_policy.clone()).into(),
        ),
        auth_state_store: Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
            db: db.clone(),
            cluster,
        }))),
        admin_token: Arc::new(None),
        login_protection: Arc::new(LoginProtectionService::new(db.clone()).await.unwrap()),
        global_params: Arc::new(params),
        listener_status: Default::default(),
        secret_backends: Arc::new(SecretBackendRegistry::new(db.clone())),
        post_quantum_policy,
        pending_closes: Default::default(),
        live_streams: Default::default(),
        viewer_slots: Default::default(),
        target_refusals: Default::default(),
    }
}
