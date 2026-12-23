use std::time::Duration;

use anyhow::Result;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, Condition, ConnectOptions, Database, DatabaseConnection, DbErr, EntityTrait,
    QueryFilter, QueryOrder, QuerySelect, SqlErr,
};
use time::OffsetDateTime;
use tracing::{error, info, warn};
use uuid::Uuid;
use warpgate_common::helpers::fs::secure_file;
use warpgate_common::{GlobalParams, TargetSessionId, UserSessionId, WarpgateConfig};
use warpgate_db_entities::Parameters::ConfigMigrationValues;
use warpgate_db_entities::{
    OtpCredential, PasswordCredential, Role, SsoCredential, TargetGroup, TargetSession, User,
    UserSession,
};
use warpgate_db_migrations::{migrate_database, migrate_database_down, migrate_database_up};

use crate::recordings::SessionRecordings;

/// Recordings whose files are removed per query in `cleanup_db`.
const RECORDING_CLEANUP_BATCH: u64 = 500;

/// Rows removed per statement by the expired-data sweep. Each batch is its own
/// short write transaction, so other writers (session registration) get the
/// SQLite write lock between batches.
const CLEANUP_DELETE_BATCH: u64 = 500;

/// Pause between sweep batches, so a waiting writer wins the lock. SQLite's
/// busy handler polls a held lock at intervals of up to 100 ms, so a shorter
/// pause lets the sweep retake the lock before a waiter polls.
const CLEANUP_BATCH_PAUSE: Duration = Duration::from_millis(100);

/// Delete the rows of `E` matching `condition` in bounded batches, each a
/// separate statement, pausing between them. Each batch reads up to
/// `CLEANUP_DELETE_BATCH` ids as its own query and deletes them by id: MySQL
/// and MariaDB reject `LIMIT` inside an `IN` subquery, so the limit cannot
/// live in the DELETE. The DELETE repeats `condition`, so a row that stopped
/// matching between the two statements is left alone.
async fn delete_in_batches<E, V>(
    db: &DatabaseConnection,
    id: E::Column,
    condition: sea_orm::Condition,
) -> Result<()>
where
    E: EntityTrait,
    V: sea_orm::TryGetable + Into<sea_orm::Value>,
{
    loop {
        let ids = E::find()
            .select_only()
            .column(id)
            .filter(condition.clone())
            .limit(CLEANUP_DELETE_BATCH)
            .into_tuple::<V>()
            .all(db)
            .await?;
        let read = ids.len() as u64;
        if read == 0 {
            return Ok(());
        }
        delete_selected::<E, V>(db, id, ids, condition.clone()).await?;
        if read < CLEANUP_DELETE_BATCH {
            return Ok(());
        }
        tokio::time::sleep(CLEANUP_BATCH_PAUSE).await;
    }
}

/// Delete the rows of `E` whose `id` is in `ids` and which still match
/// `condition`: the select that produced `ids` ran in another statement, so a
/// row may have changed since.
async fn delete_selected<E, V>(
    db: &DatabaseConnection,
    id: E::Column,
    ids: Vec<V>,
    condition: sea_orm::Condition,
) -> Result<()>
where
    E: EntityTrait,
    V: Into<sea_orm::Value>,
{
    E::delete_many()
        .filter(id.is_in(ids))
        .filter(condition)
        .exec(db)
        .await?;
    Ok(())
}

/// Delete the log rows of every target but audit older than `cutoff`, one
/// target at a time, so each read seeks through the `(target, timestamp)`
/// index. Selecting `target <> 'audit'` instead reads through the timestamp
/// index, and every batch then walks all the older audit rows first: audit
/// retention keeps those longer, so on a large log each batch takes minutes.
async fn delete_expired_logs_except_audit(
    db: &DatabaseConnection,
    cutoff: OffsetDateTime,
) -> Result<()> {
    use warpgate_db_entities::LogEntry;

    let mut after: Option<String> = None;
    loop {
        // The next target name: one seek in the index, not a read of the log.
        let mut next = LogEntry::Entity::find()
            .select_only()
            .column(LogEntry::Column::Target)
            .order_by_asc(LogEntry::Column::Target);
        if let Some(after) = after {
            next = next.filter(LogEntry::Column::Target.gt(after));
        }
        let Some(target) = next.into_tuple::<String>().one(db).await? else {
            return Ok(());
        };
        if target != "audit" {
            delete_in_batches::<LogEntry::Entity, Uuid>(
                db,
                LogEntry::Column::Id,
                Condition::all()
                    .add(Expr::col(LogEntry::Column::Target).eq(target.as_str()))
                    .add(Expr::col(LogEntry::Column::Timestamp).lt(cutoff)),
            )
            .await?;
        }
        after = Some(target);
    }
}

pub fn is_unique_violation(err: &DbErr) -> bool {
    matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_)))
}

/// Open a connection to the configured database without running migrations.
pub async fn connect_to_db(
    config: &WarpgateConfig,
    params: &GlobalParams,
) -> Result<DatabaseConnection> {
    let mut url = url::Url::parse(&config.store.database_url.expose_secret()[..])?;

    if url.scheme() == "sqlite" {
        let path = url.path();
        let mut abs_path = params.paths_relative_to().clone();
        abs_path.push(path);
        abs_path.push("db.sqlite3");

        if let Some(parent) = abs_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        url.set_path(
            abs_path
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("Failed to convert database path to string"))?,
        );
        url.set_query(Some("mode=rwc"));

        let connection = connect_to_sqlite(url.as_str()).await?;

        if params.should_secure_files() {
            secure_file(&abs_path)?;
        }

        return Ok(connection);
    }

    let mut opt = ConnectOptions::new(url.to_string());
    opt.max_connections(100)
        .min_connections(5)
        .connect_timeout(Duration::from_secs(8))
        .idle_timeout(Duration::from_secs(8))
        .max_lifetime(Duration::from_secs(8))
        .sqlx_logging(true);

    let connection = Database::connect(opt).await?;

    Ok(connection)
}

/// SQLite connections in the pool; see `connect_to_sqlite`.
#[cfg(feature = "sqlite")]
const SQLITE_MAX_CONNECTIONS: u32 = 24;

/// How long a SQLite pool connection lives before it is replaced; see
/// `sqlite_pool_options`.
#[cfg(feature = "sqlite")]
const SQLITE_MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// Pool settings for SQLite, without the release guard.
///
/// A connection, once opened, is kept: no idle close, and a lifetime of a day
/// rather than minutes. Every new connection parses the schema and grows a page
/// cache of up to ~2 MiB in small pieces; closing it frees them, but an
/// allocator that only returns whole groups (musl's mallocng, in the static
/// build) keeps most of them resident, pinned by live neighbours. With idle and
/// short lifetime closes a busy pool kept replacing connections, and the static
/// build's resident memory kept rising with them. The pool stops at
/// SQLITE_MAX_CONNECTIONS, so the most it holds is that many caches.
///
/// The lifetime is bounded, not removed, because a connection that never ends
/// can hold a read snapshot for ever: SQLite cannot checkpoint or reset the WAL
/// past the oldest frame a reader still uses, so one stuck reader makes the
/// WAL grow without bound. A connection that goes bad in a way the release
/// guard `connection_is_clean` does not see is therefore replaced at most a
/// day later, which is 24 closes a day at most, nothing like the churn of the
/// old 30 minutes. The lifetime only ends connections idle in the pool (sqlx
/// checks it on acquire and in its reaper): a reader that is checked out and
/// stuck keeps its snapshot until it is returned. Connections opened together
/// also expire together, so they are replaced in one burst a day.
#[cfg(feature = "sqlite")]
fn sqlite_pool_options(max_lifetime: Option<Duration>) -> sea_orm::sqlx::sqlite::SqlitePoolOptions {
    sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(SQLITE_MAX_CONNECTIONS)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .idle_timeout(None::<Duration>)
        .max_lifetime(max_lifetime)
}

/// WAL mode required to allow multiple concurrent writes to wait for each other
/// instead of failing
#[cfg(feature = "sqlite")]
async fn connect_to_sqlite(url: &str) -> Result<DatabaseConnection> {
    use std::str::FromStr;

    use sea_orm::SqlxSqliteConnector;
    use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};

    // NORMAL is durable in WAL mode against an application crash and costs one
    // fsync per checkpoint instead of one per commit; a power loss can lose the
    // last commits but never corrupts the database.
    let connect_options = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(30))
        // Deleting a user relies on `ON DELETE CASCADE` to remove its key,
        // password, SSO and other credential rows, and SQLite enforces that
        // only while this pragma is on for the connection. sqlx's default is
        // on; it is set here so the cascade does not depend on that default.
        .foreign_keys(true);

    // Sized for SQLite, which has one writer at a time: past a point more
    // connections only queue on its lock. Enough are kept that writers waiting
    // out a stalled lock (each holds a connection for up to the busy timeout)
    // leave room for WAL readers such as login lookups. Each sqlx-sqlite connection is its own OS thread with
    // its own page and statement caches, so the old 100 connections recycled
    // every 8 s meant up to 100 threads churning constantly; under a burst of
    // sessions the lobby's memory climbed to its limit (glibc arenas fragment
    // under thread churn). A caller waits as long for a connection as a
    // statement waits for the lock. Lifetime and idle settings are explained at
    // `sqlite_pool_options`.
    let pool = sqlite_pool_options(Some(SQLITE_MAX_LIFETIME))
        .after_release(|conn, _meta| Box::pin(connection_is_clean(conn)))
        // Also checked on hand-out, so a connection that is somehow already
        // pooled with foreign keys off is discarded before anyone uses it.
        .before_acquire(|conn, _meta| Box::pin(foreign_keys_are_on(conn)))
        .connect_with(connect_options)
        .await?;

    Ok(SqlxSqliteConnector::from_sqlx_sqlite_pool(pool))
}

/// `after_release` guard for the SQLite pool: false if the connection must not
/// be reused because it still holds, or believes it holds, a transaction.
///
/// sqlx-sqlite 0.8.6 keeps a `transaction_depth` counter beside SQLite's own
/// state. When SQLite rolls a transaction back by itself (SQLITE_FULL, IOERR,
/// BUSY, NOMEM), sqlx's following ROLLBACK fails and the counter stays at 1. On
/// that connection the next `begin()` becomes a `SAVEPOINT`, which opens a real
/// transaction that `ROLLBACK TO` never ends: the connection keeps the WAL write
/// lock for good and every other writer gets "database is locked" until the
/// process restarts. Nothing may be inside a transaction when a connection is
/// released, so either signal means the connection is dropped and replaced.
/// A connection whose `foreign_keys` pragma is not 1 is dropped too.
#[cfg(feature = "sqlite")]
async fn connection_is_clean(
    conn: &mut sea_orm::sqlx::SqliteConnection,
) -> Result<bool, sea_orm::sqlx::Error> {
    use sea_orm::sqlx::Connection;

    // SQLite's own state: autocommit is off while a transaction is open. Taking
    // the lock goes through the worker's queue, so a ROLLBACK queued when a
    // transaction was dropped without a commit has run by the time it returns.
    let mut handle = conn.lock_handle().await?;
    // SAFETY: the handle is locked out of the worker thread for the duration of
    // the call, and `sqlite3_get_autocommit` only reads connection state. sqlx
    // 0.8 offers no safe accessor for it.
    #[allow(unsafe_code)]
    let in_transaction =
        unsafe { libsqlite3_sys::sqlite3_get_autocommit(handle.as_raw_handle().as_ptr()) == 0 };
    drop(handle);

    // sqlx's counter: non-zero means a begin was never matched by a successful
    // commit or rollback. Read only after the lock, for the same reason: before
    // it, a queued ROLLBACK may not have brought the counter back to 0 yet.
    let counted = conn.is_in_transaction();

    if counted || in_transaction {
        tracing::warn!(
            counted,
            in_transaction,
            "Dropping a SQLite connection released inside a transaction (it would hold the write lock)"
        );
        return Ok(false);
    }

    foreign_keys_are_on(conn).await
}

/// Foreign keys must be on for every pooled connection (deleting a user relies
/// on ON DELETE CASCADE). A connection with them off, such as one left so by a
/// migration that toggled the pragma, is dropped. Used by `after_release` (via
/// `connection_is_clean`) and by `before_acquire`.
#[cfg(feature = "sqlite")]
async fn foreign_keys_are_on(
    conn: &mut sea_orm::sqlx::SqliteConnection,
) -> Result<bool, sea_orm::sqlx::Error> {
    let foreign_keys: i64 = sea_orm::sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *conn)
        .await?;
    if foreign_keys != 1 {
        tracing::warn!("Dropping a SQLite connection with foreign_keys off");
        return Ok(false);
    }
    Ok(true)
}

#[cfg(not(feature = "sqlite"))]
async fn connect_to_sqlite(_url: &str) -> Result<DatabaseConnection> {
    anyhow::bail!("SQLite support is not enabled in this build")
}

pub async fn connect_to_db_and_migrate(
    config: &WarpgateConfig,
    params: &GlobalParams,
) -> Result<DatabaseConnection> {
    let connection = connect_to_db(config, params).await?;
    // Publish the config-file settings that have moved into the parameters row
    // so the migrations can copy them into the DB; afterwards the config file's
    // copies are ignored.
    warpgate_db_entities::Parameters::set_config_migration_values(
        ConfigMigrationValues::from_config(config),
    );
    migrate_database(&connection).await?;
    Ok(connection)
}

/// Apply all pending migrations.
pub async fn migrate_all(connection: &DatabaseConnection) -> Result<()> {
    migrate_database(connection).await?;
    Ok(())
}

/// Apply `steps` pending migrations.
pub async fn migrate_up(connection: &DatabaseConnection, steps: u32) -> Result<()> {
    migrate_database_up(connection, steps).await?;
    Ok(())
}

/// Revert `steps` applied migrations.
pub async fn migrate_down(connection: &DatabaseConnection, steps: u32) -> Result<()> {
    migrate_database_down(connection, steps).await?;
    Ok(())
}

pub async fn cleanup_db(
    db: &DatabaseConnection,
    recordings: &SessionRecordings,
    retention: &Duration,
    audit_retention: &Duration,
) -> Result<()> {
    use warpgate_db_entities::{
        LogEntry, Recording, SessionApprovalRequest, Ticket, TicketRequest,
    };
    let audit_cutoff = OffsetDateTime::now_utc() - time::Duration::try_from(*audit_retention)?;
    let recording_cutoff = OffsetDateTime::now_utc() - time::Duration::try_from(*retention)?;

    while SessionApprovalRequest::delete_batch_before(db, audit_cutoff, CLEANUP_DELETE_BATCH)
        .await?
        >= CLEANUP_DELETE_BATCH
    {
        tokio::time::sleep(CLEANUP_BATCH_PAUSE).await;
    }

    delete_in_batches::<LogEntry::Entity, Uuid>(
        db,
        LogEntry::Column::Id,
        Condition::all()
            .add(Expr::col(LogEntry::Column::Target).eq("audit"))
            .add(Expr::col(LogEntry::Column::Timestamp).lt(audit_cutoff)),
    )
    .await?;

    delete_expired_logs_except_audit(db, recording_cutoff).await?;

    {
        // A subquery, not a materialised id list: SQLite caps bind variables.
        let active_tickets = sea_orm::sea_query::Query::select()
            .column(Ticket::Column::Id)
            .from(Ticket::Entity)
            .and_where(
                Expr::col(Ticket::Column::Expiry)
                    .is_null()
                    .or(Expr::col(Ticket::Column::Expiry).gt(OffsetDateTime::now_utc())),
            )
            .to_owned();

        delete_in_batches::<TicketRequest::Entity, Uuid>(
            db,
            TicketRequest::Column::Id,
            Condition::all()
                .add(Expr::col(TicketRequest::Column::Created).lt(audit_cutoff))
                .add(
                    Expr::col(TicketRequest::Column::TicketId)
                        .is_null()
                        .or(TicketRequest::Column::TicketId.not_in_subquery(active_tickets)),
                ),
        )
        .await?;
    }

    // Recordings are cleaned up by their parent session's `ended`, not their
    // own: a session ended abnormally (inactivity reaper, node shutdown, admin
    // close) never finalizes its recording, so `recording.ended` stays null and
    // the files would otherwise leak on disk forever.
    //
    // A production database can hold more expired sessions than SQLite allows
    // bind variables in one statement, so no query below takes the session ids
    // as a list: they select expired sessions with a subquery, and the one step
    // that needs the recordings themselves (removing their files) pages through
    // them.
    let expired_sessions = || {
        sea_orm::sea_query::Query::select()
            .column(TargetSession::Column::Id)
            .from(TargetSession::Entity)
            .and_where(Expr::col(TargetSession::Column::Ended).is_not_null())
            .and_where(Expr::col(TargetSession::Column::Ended).lt(recording_cutoff))
            .to_owned()
    };

    // Keyset pagination on the recording id: no row is deleted until every page
    // has been read, so "the first N rows" would not advance. A row whose file
    // removal fails is still deleted below, so its file is left orphaned, as
    // before this change.
    let mut after: Option<Uuid> = None;
    loop {
        let mut query = Recording::Entity::find()
            .filter(Recording::Column::SessionId.in_subquery(expired_sessions()))
            .order_by_asc(Recording::Column::Id)
            .limit(RECORDING_CLEANUP_BATCH);
        if let Some(after) = after {
            query = query.filter(Recording::Column::Id.gt(after));
        }
        let batch = query.all(db).await?;
        let Some(last) = batch.last() else {
            break;
        };
        after = Some(last.id);

        for recording in batch {
            if let Err(error) = recordings
                .remove(&recording.session_id, &recording.name)
                .await
            {
                error!(session=%recording.session_id, name=%recording.name, %error, "Failed to remove recording");
            }
        }
    }

    // Recording rows are deleted explicitly rather than left to the FK
    // cascade so that the file removal above and the row removal form one
    // visible, ordered sequence.
    delete_in_batches::<Recording::Entity, Uuid>(
        db,
        Recording::Column::Id,
        Condition::all().add(Recording::Column::SessionId.in_subquery(expired_sessions())),
    )
    .await?;

    delete_in_batches::<TargetSession::Entity, TargetSessionId>(
        db,
        TargetSession::Column::Id,
        Condition::all()
            .add(Expr::col(TargetSession::Column::Ended).is_not_null())
            .add(Expr::col(TargetSession::Column::Ended).lt(recording_cutoff)),
    )
    .await?;

    // Keep user sessions who still have target sessions referencing them
    delete_in_batches::<UserSession::Entity, UserSessionId>(
        db,
        UserSession::Column::Id,
        Condition::all()
            .add(UserSession::Column::Ended.is_not_null())
            .add(UserSession::Column::Ended.lt(recording_cutoff))
            .add(
                UserSession::Column::Id.not_in_subquery(
                    sea_orm::sea_query::Query::select()
                        .column(TargetSession::Column::UserSessionId)
                        .from(TargetSession::Entity)
                        .and_where(Expr::col(TargetSession::Column::UserSessionId).is_not_null())
                        .to_owned(),
                ),
            ),
    )
    .await?;

    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{Database, EntityTrait, PaginatorTrait};
    use uuid::Uuid;
    use warpgate_db_entities::HttpSession;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    /// A temp-file database with one pooled connection and the release guard.
    async fn guarded_pool(path: &std::path::Path) -> sea_orm::sqlx::SqlitePool {
        use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_millis(200));
        SqlitePoolOptions::new()
            .max_connections(1)
            .after_release(|conn, _meta| Box::pin(connection_is_clean(conn)))
            .connect_with(options)
            .await
            .unwrap()
    }

    /// The recordings flag must not reach the database file: still exactly 0600.
    #[tokio::test]
    async fn database_file_is_secured_exactly_even_with_the_recordings_flag() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("wg-db-secure-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let params = GlobalParams::new(dir.join("warpgate.yaml"), true)
            .unwrap()
            .with_recordings_keep_group_read(true);
        let config = WarpgateConfig {
            store: warpgate_common::WarpgateConfigStore::default(),
        };

        let db = connect_to_db(&config, &params).await.unwrap();
        let db_file = dir.join("data/db/db.sqlite3");
        let mode = std::fs::metadata(&db_file).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);

        db.close().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn sqlite_pool_keeps_its_connections_open() {
        let dir = std::env::temp_dir().join(format!("wg-pool-keep-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite:{}", dir.join("db.sqlite3").display());
        let db = connect_to_sqlite(&url).await.unwrap();

        // Closing idle connections, or old ones every few minutes, churns SQLite
        // page caches through the allocator, which the static (musl) build never
        // gives back. A day-long lifetime is rare enough not to.
        let options = db.get_sqlite_connection_pool().options();
        assert_eq!(options.get_idle_timeout(), None);
        assert_eq!(options.get_max_lifetime(), Some(SQLITE_MAX_LIFETIME));
        assert_eq!(options.get_max_connections(), SQLITE_MAX_CONNECTIONS);

        db.close().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn sqlite_pool_lifetime_ends_a_pinned_read_snapshot_so_the_wal_can_checkpoint() {
        use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqliteJournalMode};
        use sea_orm::sqlx::{Connection, Executor};

        /// `PRAGMA wal_checkpoint(TRUNCATE)` on `conn`: true if it was blocked.
        async fn checkpoint_blocked(conn: &mut SqliteConnection) -> bool {
            let (busy, _, _): (i64, i64, i64) =
                sea_orm::sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
                    .fetch_one(conn)
                    .await
                    .unwrap();
            busy != 0
        }

        /// A pooled connection pins a read snapshot, is returned to the pool
        /// still holding it, and a writer then fills the WAL. Returns whether the
        /// WAL could be checkpointed once `lifetime` (plus a margin) had passed,
        /// or `None` when the setup took longer than `lifetime`: the pool had
        /// then already replaced the connection, so the run shows nothing.
        async fn checkpoint_after_lifetime(lifetime: Option<Duration>) -> Option<bool> {
            let dir = std::env::temp_dir().join(format!("wg-pool-life-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("db.sqlite3");
            let options = SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .busy_timeout(Duration::from_millis(200));

            // Before the connection exists, so the time since this is never
            // less than the connection's age.
            let started = std::time::Instant::now();

            // The production pool settings, minus the release guard: the guard
            // would drop a connection that is inside a transaction, and this
            // test is about the connection the guard does not see.
            let pool = sqlite_pool_options(lifetime)
                .max_connections(1)
                .connect_with(options.clone())
                .await
                .unwrap();
            let mut writer = SqliteConnection::connect_with(&options).await.unwrap();
            writer
                .execute("CREATE TABLE t (id INTEGER, pad TEXT)")
                .await
                .unwrap();
            writer
                .execute("INSERT INTO t VALUES (1, 'x')")
                .await
                .unwrap();

            // Pin a snapshot on the pooled connection and hand it back to the pool.
            let mut pinned = pool.acquire().await.unwrap();
            pinned.execute("BEGIN").await.unwrap();
            pinned.execute("SELECT * FROM t").await.unwrap();
            drop(pinned);

            // Later commits go to the WAL, beyond what the reader may see.
            for i in 2..50 {
                sea_orm::sqlx::query("INSERT INTO t VALUES (?, ?)")
                    .bind(i)
                    .bind("x".repeat(1000))
                    .execute(&mut writer)
                    .await
                    .unwrap();
            }
            let outcome = if checkpoint_blocked(&mut writer).await {
                // Past the lifetime the pool replaces the connection when it is next used.
                let margin = Duration::from_millis(300);
                tokio::time::sleep(lifetime.unwrap_or(Duration::ZERO) + margin).await;
                drop(pool.acquire().await.unwrap());

                let blocked = checkpoint_blocked(&mut writer).await;
                let wal_len = std::fs::metadata(dir.join("db.sqlite3-wal"))
                    .map(|m| m.len())
                    .unwrap_or(0);
                if !blocked {
                    assert_eq!(
                        wal_len, 0,
                        "a completed TRUNCATE checkpoint empties the WAL"
                    );
                }
                Some(!blocked)
            } else {
                // The pool's reaper closes an idle connection past its lifetime,
                // so on a slow machine the snapshot can be gone already. Only
                // then is an unblocked checkpoint no finding.
                assert!(
                    lifetime.is_some_and(|lifetime| started.elapsed() >= lifetime),
                    "the pinned snapshot must block the checkpoint, or the test proves nothing"
                );
                None
            };

            writer.close().await.unwrap();
            pool.close().await;
            std::fs::remove_dir_all(&dir).unwrap();
            outcome
        }

        // Without a lifetime the stuck snapshot pins the WAL for as long as the
        // pool lives; with one, the connection is replaced and the WAL resets.
        assert_eq!(
            checkpoint_after_lifetime(None).await,
            Some(false),
            "control: with no lifetime the pinned snapshot keeps blocking checkpoints"
        );

        // A run the machine was too slow for says nothing: try a longer lifetime.
        let mut lifetime = Duration::from_millis(300);
        let replaced = loop {
            if let Some(replaced) = checkpoint_after_lifetime(Some(lifetime)).await {
                break replaced;
            }
            assert!(
                lifetime < Duration::from_secs(30),
                "the setup outlasted every lifetime tried, up to {lifetime:?}"
            );
            lifetime *= 2;
        };
        assert!(
            replaced,
            "a connection past its lifetime is replaced, releasing its snapshot"
        );
    }

    #[tokio::test]
    async fn released_connection_inside_a_transaction_is_dropped_and_frees_the_lock() {
        use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
        use sea_orm::sqlx::{Connection, Executor};

        let dir = std::env::temp_dir().join(format!("wg-stuck-tx-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite3");
        let pool = guarded_pool(&path).await;
        pool.execute("CREATE TABLE t (id INTEGER)").await.unwrap();

        // The stuck state: a connection returned to the pool holding the write lock.
        let mut conn = pool.acquire().await.unwrap();
        conn.execute("BEGIN IMMEDIATE").await.unwrap();
        conn.execute("INSERT INTO t VALUES (1)").await.unwrap();
        drop(conn);

        // Without the guard the only pooled connection would be reused as it is.
        // With it, the connection is closed (rolling the transaction back) and the
        // lock is free for another connection.
        // The guard closes the connection in the background, so this waits on the
        // lock for up to 10 s rather than racing that close on a busy runner.
        let mut other = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&path)
                .busy_timeout(Duration::from_secs(10)),
        )
        .await
        .unwrap();
        other
            .execute("INSERT INTO t VALUES (2)")
            .await
            .expect("the released connection must not still hold the write lock");

        // The pool hands out a fresh, clean connection and the abandoned row is gone.
        let mut fresh = pool.acquire().await.unwrap();
        assert!(!fresh.is_in_transaction());
        let rows: Vec<(i64,)> = sea_orm::sqlx::query_as("SELECT id FROM t")
            .fetch_all(&mut *fresh)
            .await
            .unwrap();
        assert_eq!(rows, vec![(2,)]);

        drop(fresh);
        pool.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn connection_with_a_desynced_transaction_depth_is_not_clean() {
        use sea_orm::sqlx::{Connection, Executor};

        let dir = std::env::temp_dir().join(format!("wg-desync-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite3");
        let pool = guarded_pool(&path).await;

        let mut conn = pool.acquire().await.unwrap();
        assert!(connection_is_clean(&mut conn).await.unwrap());

        // SQLite ends the transaction by itself (as it does on SQLITE_FULL);
        // sqlx's own ROLLBACK then fails and its depth stays at 1.
        let mut tx = conn.begin().await.unwrap();
        (&mut *tx).execute("ROLLBACK").await.unwrap();
        assert!(tx.rollback().await.is_err());
        assert!(
            conn.is_in_transaction(),
            "sqlx must still count the transaction"
        );

        assert!(!connection_is_clean(&mut conn).await.unwrap());

        // Released, it is dropped: the pool's only slot gets a new connection
        // whose counter starts at 0.
        drop(conn);
        let mut fresh = pool.acquire().await.unwrap();
        assert!(
            !fresh.is_in_transaction(),
            "the pool must replace the desynced connection"
        );
        assert!(connection_is_clean(&mut fresh).await.unwrap());

        drop(fresh);
        pool.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    async fn open_session(db: &DatabaseConnection, node_id: Option<Uuid>) -> Uuid {
        open_session_for_user(db, node_id, Uuid::new_v4()).await
    }

    async fn open_session_for_user(
        db: &DatabaseConnection,
        node_id: Option<Uuid>,
        user_id: Uuid,
    ) -> Uuid {
        let id = Uuid::new_v4();
        UserSession::Entity::insert(UserSession::ActiveModel {
            id: Set(warpgate_common::UserSessionId(id)),
            username: Set(Some("alice".into())),
            user_id: Set(Some(user_id)),
            remote_address: Set("127.0.0.1:1".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set(if node_id.is_some() { "SSH" } else { "HTTP" }.into()),
            node_id: Set(node_id.map(warpgate_common::NodeId)),
            auth_state_node_id: Set(None),
        })
        .exec_without_returning(db)
        .await
        .unwrap();
        id
    }

    /// The close-everything sweep must reach sessions no node holds a handle
    /// for — that is its whole point — and log everyone out by deleting their
    /// stored browser sessions.
    #[tokio::test]
    async fn revoke_all_ends_detached_sessions_and_their_cookies() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let direct = open_session(&db, Some(Uuid::new_v4())).await;
        let detached_http = open_session(&db, None).await;
        HttpSession::Entity::insert(HttpSession::ActiveModel {
            id: Set("cookie".into()),
            expires: Set(None),
            data: Set("{}".into()),
            updated: Set(OffsetDateTime::now_utc()),
            user_session_id: Set(Some(warpgate_common::UserSessionId(detached_http))),
            ..Default::default()
        })
        .exec_without_returning(&db)
        .await
        .unwrap();

        crate::SessionsFilter::All.revoke(&db).await.unwrap();

        for id in [direct, detached_http] {
            assert!(
                UserSession::Entity::find_by_id(warpgate_common::UserSessionId(id))
                    .one(&db)
                    .await
                    .unwrap()
                    .unwrap()
                    .ended
                    .is_some()
            );
        }
        assert_eq!(HttpSession::Entity::find().count(&db).await.unwrap(), 0);
    }

    /// Every read the sweep makes of the log goes through the `(target,
    /// timestamp)` index. Through the timestamp index, each batch of old
    /// non-audit rows first walks every older audit row, which audit retention
    /// keeps longer: on a large log that is minutes per batch.
    #[tokio::test]
    async fn cleanup_db_reads_the_log_by_target() {
        use std::sync::{Arc, Mutex};

        use sea_orm::{ActiveModelTrait, ConnectionTrait, DbBackend, Statement};
        use warpgate_db_entities::LogEntry;

        set_config_migration_values(ConfigMigrationValues::default());
        let root = std::env::temp_dir().join(format!("wg-cleanup-plan-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let mut db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let now = OffsetDateTime::now_utc();
        let old = now - time::Duration::days(100);
        let log = |target: &str, timestamp| LogEntry::ActiveModel {
            id: Set(Uuid::new_v4()),
            text: Set("x".into()),
            target: Set(target.into()),
            values: Set(serde_json::json!({})),
            timestamp: Set(timestamp),
            session_id: Set(None),
            username: Set(None),
            related_users: Set(None),
            related_access_roles: Set(None),
            related_admin_roles: Set(None),
        };
        for (target, timestamp, count) in [
            ("audit", old, 30),
            ("audit", now, 2),
            ("http", old, 3),
            ("ssh", old, 4),
            ("ssh", now, 5),
            ("warpgate", old, 6),
        ] {
            for _ in 0..count {
                log(target, timestamp).insert(&db).await.unwrap();
            }
        }

        let seen: Arc<Mutex<Vec<Statement>>> = Arc::default();
        {
            let seen = seen.clone();
            db.set_metric_callback(move |info| {
                if info.statement.sql.contains("\"log\"") {
                    seen.lock().unwrap().push(info.statement.clone());
                }
            });
        }
        let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
        let recordings = SessionRecordings::new(db.clone(), &params);
        let retention = Duration::from_secs(30 * 24 * 3600);
        let audit_retention = Duration::from_secs(365 * 24 * 3600);
        cleanup_db(&db, &recordings, &retention, &audit_retention)
            .await
            .unwrap();
        let statements = std::mem::take(&mut *seen.lock().unwrap());

        let mut plans = vec![];
        for statement in statements
            .iter()
            .filter(|s| s.sql.trim_start().starts_with("SELECT"))
        {
            let explain = Statement::from_sql_and_values(
                DbBackend::Sqlite,
                format!("EXPLAIN QUERY PLAN {}", statement.sql),
                statement.values.clone().map(|v| v.0).unwrap_or_default(),
            );
            for row in db.query_all(explain).await.unwrap() {
                let detail: String = row.try_get("", "detail").unwrap();
                plans.push((statement.sql.clone(), detail));
            }
        }
        assert!(!plans.is_empty(), "the sweep read nothing from the log");
        for (sql, detail) in &plans {
            assert!(
                detail.contains("log_target_timestamp"),
                "the sweep reads the log without the (target, timestamp) index: \
                 {detail} for {sql}"
            );
        }

        let mut left = vec![];
        for row in db
            .query_all(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT target, COUNT(*) AS c FROM log GROUP BY target ORDER BY target",
            ))
            .await
            .unwrap()
        {
            let target: String = row.try_get("", "target").unwrap();
            let count: i64 = row.try_get("", "c").unwrap();
            left.push((target, count));
        }
        assert_eq!(
            left,
            vec![("audit".to_string(), 32), ("ssh".to_string(), 5)]
        );

        db.close().await.unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// `delete_in_batches` selects ids, then deletes them in a second statement.
    /// A row that stopped matching the condition in between must stay.
    #[tokio::test]
    async fn batch_delete_spares_a_row_that_stopped_matching_after_the_select() {
        use sea_orm::{ActiveModelTrait, IntoActiveModel};
        use warpgate_common::{TargetSessionId, UserSessionId};

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let old = OffsetDateTime::now_utc() - time::Duration::days(100);
        let mut ids = vec![];
        for _ in 0..3 {
            let id = TargetSessionId(Uuid::new_v4());
            TargetSession::ActiveModel {
                id: Set(id),
                user_session_id: Set(UserSessionId(Uuid::new_v4())),
                target_snapshot: Set("{}".into()),
                target_id: Set(Uuid::new_v4()),
                started: Set(old),
                ended: Set(Some(old)),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            ids.push(id);
        }
        let cutoff = OffsetDateTime::now_utc() - time::Duration::days(30);
        let condition = || {
            Condition::all()
                .add(Expr::col(TargetSession::Column::Ended).is_not_null())
                .add(Expr::col(TargetSession::Column::Ended).lt(cutoff))
        };

        // The select takes all three; then one session is un-ended.
        let selected = TargetSession::Entity::find()
            .select_only()
            .column(TargetSession::Column::Id)
            .filter(condition())
            .into_tuple::<TargetSessionId>()
            .all(&db)
            .await
            .unwrap();
        assert_eq!(selected.len(), 3);
        let mut live = TargetSession::Entity::find_by_id(ids[0])
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        live.ended = Set(None);
        live.update(&db).await.unwrap();

        delete_selected::<TargetSession::Entity, TargetSessionId>(
            &db,
            TargetSession::Column::Id,
            selected,
            condition(),
        )
        .await
        .unwrap();

        let left = TargetSession::Entity::find()
            .select_only()
            .column(TargetSession::Column::Id)
            .into_tuple::<TargetSessionId>()
            .all(&db)
            .await
            .unwrap();
        assert_eq!(left, vec![ids[0]]);
    }

    /// The sweep deletes in short batches, so writers running alongside it (a
    /// login registering a session) get the lock and none fail as busy, while
    /// every expired row goes and every live one stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cleanup_db_batches_let_concurrent_writers_through() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
        use sea_orm::{
            ActiveModelTrait, ConnectionTrait, PaginatorTrait, SqlxSqliteConnector,
            TransactionTrait,
        };
        use warpgate_common::{TargetSessionId, UserSessionId};
        use warpgate_db_entities::LogEntry;

        set_config_migration_values(ConfigMigrationValues::default());
        let root = std::env::temp_dir().join(format!("wg-cleanup-batch-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        // A short busy timeout: a writer starved by one long sweep transaction
        // fails with "database is locked" instead of waiting it out.
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(root.join("db.sqlite3"))
                    .create_if_missing(true)
                    .foreign_keys(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .busy_timeout(Duration::from_millis(1500)),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        migrate_database(&db).await.unwrap();
        let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
        let recordings = SessionRecordings::new(db.clone(), &params);

        let now = OffsetDateTime::now_utc();
        let old = now - time::Duration::days(100);
        let per_kind = CLEANUP_DELETE_BATCH as usize * 3 + 7;
        let kept_each = 20usize;

        let log = |target: &str, timestamp| LogEntry::ActiveModel {
            id: Set(Uuid::new_v4()),
            text: Set("x".into()),
            target: Set(target.into()),
            values: Set(serde_json::json!({})),
            timestamp: Set(timestamp),
            session_id: Set(None),
            username: Set(None),
            related_users: Set(None),
            related_access_roles: Set(None),
            related_admin_roles: Set(None),
        };
        let session = move |ended: Option<OffsetDateTime>| TargetSession::ActiveModel {
            id: Set(TargetSessionId(Uuid::new_v4())),
            user_session_id: Set(UserSessionId(Uuid::new_v4())),
            target_snapshot: Set("{}".into()),
            target_id: Set(Uuid::new_v4()),
            started: Set(old),
            ended: Set(ended),
            ..Default::default()
        };

        let tx = db.begin().await.unwrap();
        for target in ["audit", "ssh"] {
            for _ in 0..per_kind {
                log(target, old).insert(&tx).await.unwrap();
            }
            for _ in 0..kept_each {
                log(target, now).insert(&tx).await.unwrap();
            }
        }
        for _ in 0..per_kind {
            session(Some(old)).insert(&tx).await.unwrap();
        }
        for _ in 0..kept_each {
            session(Some(now)).insert(&tx).await.unwrap();
            session(None).insert(&tx).await.unwrap();
        }
        tx.commit().await.unwrap();

        // While a statement holds the write lock no writer can commit, so every
        // row it deletes sees the same newest session rowid. The probe records
        // that rowid per deleted audit log row (one sweep step, so the
        // other steps' pauses cannot count): a sweep in separate short batches
        // shows the writer's commits landing between them, one long delete does
        // not.
        db.execute_unprepared(
            "CREATE TABLE sweep_probe (newest_session INTEGER NOT NULL); \
             CREATE TRIGGER sweep_probe_trigger AFTER DELETE ON log WHEN OLD.target = 'audit' BEGIN \
               INSERT INTO sweep_probe \
               SELECT COALESCE(MAX(rowid), 0) FROM target_sessions; \
             END;",
        )
        .await
        .unwrap();

        let sweep_done = Arc::new(AtomicBool::new(false));
        let writer = {
            let db = db.clone();
            let sweep_done = sweep_done.clone();
            tokio::spawn(async move {
                let mut written = 0usize;
                while !sweep_done.load(Ordering::Acquire) {
                    // What a login does: register a session, and log it.
                    session(None).insert(&db).await?;
                    log("ssh", OffsetDateTime::now_utc()).insert(&db).await?;
                    written += 1;
                    tokio::task::yield_now().await;
                }
                Ok::<_, DbErr>(written)
            })
        };

        let retention = Duration::from_secs(30 * 24 * 3600);
        let sweep = cleanup_db(&db, &recordings, &retention, &retention).await;
        sweep_done.store(true, Ordering::Release);
        sweep.unwrap();
        let written = writer.await.unwrap().expect("a concurrent write failed");
        assert!(written > 0, "the writer never ran alongside the sweep");

        let live_logs = LogEntry::Entity::find().count(&db).await.unwrap() as usize;
        assert_eq!(live_logs, 2 * kept_each + written);
        let old_logs = LogEntry::Entity::find()
            .filter(LogEntry::Column::Timestamp.lt(now - time::Duration::days(1)))
            .count(&db)
            .await
            .unwrap();
        assert_eq!(old_logs, 0);
        let sessions = TargetSession::Entity::find().count(&db).await.unwrap() as usize;
        assert_eq!(sessions, 2 * kept_each + written);
        let seen = db
            .query_one(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Sqlite,
                "SELECT COUNT(DISTINCT newest_session) AS c FROM sweep_probe",
            ))
            .await
            .unwrap()
            .unwrap();
        let distinct: i64 = seen.try_get("", "c").unwrap();
        assert!(
            distinct >= 2,
            "no concurrent write committed between the sweep's delete batches"
        );
        let expired_sessions = TargetSession::Entity::find()
            .filter(TargetSession::Column::Ended.lt(now - time::Duration::days(1)))
            .count(&db)
            .await
            .unwrap();
        assert_eq!(expired_sessions, 0);

        db.close().await.unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// More expired sessions than SQLite has bind variables (32,766): cleanup
    /// must still remove them all, their recordings and files, and keep the rest.
    #[tokio::test]
    async fn cleanup_db_handles_more_expired_sessions_than_sqlite_has_variables() {
        use sea_orm::{ActiveModelTrait, ConnectionTrait, IntoActiveModel, PaginatorTrait};
        use warpgate_common::{TargetSessionId, UserSessionId};
        use warpgate_db_entities::Parameters::{
            self, RecordingsDiskConfig, RecordingsStorageConfig,
        };
        use warpgate_db_entities::Recording::{self, RecordingKind};
        use warpgate_db_entities::TargetSession;

        const BULK: u32 = 40_000;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let root = std::env::temp_dir().join(format!("wg-cleanup-bulk-{}", Uuid::new_v4()));
        let rec_root = root.join("recordings");
        std::fs::create_dir_all(&rec_root).unwrap();
        let mut parameters = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        parameters.recordings_enable = Set(true);
        parameters.recordings_storage = Set(serde_json::to_string(&RecordingsStorageConfig::Disk(
            RecordingsDiskConfig {
                path: rec_root.to_string_lossy().into_owned(),
            },
        ))
        .unwrap());
        parameters.update(&db).await.unwrap();
        let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
        let recordings = SessionRecordings::new(db.clone(), &params);

        let now = OffsetDateTime::now_utc();
        let old = now - time::Duration::days(100);
        let session = |ended: Option<OffsetDateTime>| {
            let id = TargetSessionId(Uuid::new_v4());
            (
                id,
                TargetSession::ActiveModel {
                    id: Set(id),
                    user_session_id: Set(UserSessionId(Uuid::new_v4())),
                    target_snapshot: Set("{}".into()),
                    target_id: Set(Uuid::new_v4()),
                    started: Set(old),
                    ended: Set(ended),
                    ..Default::default()
                },
            )
        };

        // Templates for the bulk copy, plus the sessions that carry recordings.
        let (bulk_template, bulk_model) = session(Some(old));
        bulk_model.insert(&db).await.unwrap();
        let mut expired = vec![bulk_template];
        let mut kept = vec![];
        let mut expired_recordings = vec![];
        let mut kept_recordings = vec![];
        for (ended, is_expired) in [(Some(old), true), (Some(now), false), (None, false)] {
            for _ in 0..3 {
                let (id, model) = session(ended);
                model.insert(&db).await.unwrap();
                let name = format!("rec-{}", Uuid::new_v4());
                Recording::ActiveModel {
                    id: Set(Uuid::new_v4()),
                    name: Set(name.clone()),
                    started: Set(old),
                    ended: Set(None),
                    session_id: Set(id),
                    kind: Set(RecordingKind::Terminal),
                    metadata: Set("{}".into()),
                    generation: Set(3),
                }
                .insert(&db)
                .await
                .unwrap();
                let folder = rec_root.join(id.to_string()).join(&name);
                std::fs::create_dir_all(&folder).unwrap();
                std::fs::write(folder.join("data.ndjson"), "{}").unwrap();
                if is_expired {
                    expired.push(id);
                    expired_recordings.push(folder);
                } else {
                    kept.push(id);
                    kept_recordings.push(folder);
                }
            }
        }

        // More recordings on an expired session than one removal page holds, so
        // the keyset pagination over recording files crosses a page boundary.
        for _ in 0..RECORDING_CLEANUP_BATCH + 100 {
            let name = format!("rec-{}", Uuid::new_v4());
            Recording::ActiveModel {
                id: Set(Uuid::new_v4()),
                name: Set(name.clone()),
                started: Set(old),
                ended: Set(None),
                session_id: Set(expired[0]),
                kind: Set(RecordingKind::Terminal),
                metadata: Set("{}".into()),
                generation: Set(3),
            }
            .insert(&db)
            .await
            .unwrap();
            let folder = rec_root.join(expired[0].to_string()).join(&name);
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("data.ndjson"), "{}").unwrap();
            expired_recordings.push(folder);
        }
        assert!(expired_recordings.len() > RECORDING_CLEANUP_BATCH as usize);

        // Bulk expired sessions: copies of the template row with fresh ids.
        db.execute_unprepared(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {BULK}) \
             INSERT INTO target_sessions \
               (id, user_session_id, target_snapshot, target_id, started, ended) \
             SELECT randomblob(16), randomblob(16), t.target_snapshot, randomblob(16), \
                    t.started, t.ended \
             FROM n, (SELECT * FROM target_sessions WHERE ended IS NOT NULL \
                      ORDER BY ended LIMIT 1) t",
        ))
        .await
        .unwrap();

        let total = TargetSession::Entity::find().count(&db).await.unwrap();
        assert!(total > 32_766 + 9, "seeded only {total} sessions");

        cleanup_db(
            &db,
            &recordings,
            &Duration::from_secs(30 * 24 * 3600),
            &Duration::from_secs(30 * 24 * 3600),
        )
        .await
        .unwrap();

        let remaining = TargetSession::Entity::find().all(&db).await.unwrap();
        let mut remaining_ids: Vec<_> = remaining.iter().map(|s| s.id.0).collect();
        let mut kept_ids: Vec<_> = kept.iter().map(|s| s.0).collect();
        remaining_ids.sort();
        kept_ids.sort();
        assert_eq!(remaining_ids, kept_ids);
        assert!(!expired.iter().any(|id| remaining_ids.contains(&id.0)));

        let remaining_recordings = Recording::Entity::find().all(&db).await.unwrap();
        assert_eq!(remaining_recordings.len(), kept_recordings.len());
        assert!(remaining_recordings
            .iter()
            .all(|r| kept.contains(&r.session_id)));
        assert!(expired_recordings.iter().all(|f| !f.exists()));
        assert!(kept_recordings.iter().all(|f| f.exists()));

        db.close().await.unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The approval-request sweep deletes by composite key in batches of
    /// `CLEANUP_DELETE_BATCH`: with more than two batches of expired rows,
    /// every one of them must go and the recent ones must stay.
    #[tokio::test]
    async fn cleanup_db_deletes_approval_requests_across_batches() {
        use sea_orm::{ActiveModelTrait, PaginatorTrait, TransactionTrait};
        use warpgate_common::NodeId;
        use warpgate_common::auth::ApprovalKind;
        use warpgate_db_entities::SessionApprovalRequest::{self, ApprovalRequestStatus};

        const EXPIRED: usize = CLEANUP_DELETE_BATCH as usize * 2 + 1;
        const KEPT: usize = 3;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let root = std::env::temp_dir().join(format!("wg-cleanup-approvals-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
        let recordings = SessionRecordings::new(db.clone(), &params);

        let now = OffsetDateTime::now_utc();
        let old = now - time::Duration::days(100);
        let request =
            |n: usize, started, status, consumed_at| SessionApprovalRequest::ActiveModel {
                session_id: Set(UserSessionId(Uuid::new_v4())),
                kind: Set(if n % 2 == 0 {
                    ApprovalKind::User
                } else {
                    ApprovalKind::Admin
                }),
                node_id: Set(NodeId(Uuid::new_v4())),
                protocol: Set("SSH".into()),
                username: Set("alice".into()),
                user_id: Set(Uuid::new_v4()),
                target: Set(format!("target-{n}")),
                started: Set(started),
                status: Set(status),
                consumed_at: Set(consumed_at),
                ..Default::default()
            };

        let tx = db.begin().await.unwrap();
        for n in 0..EXPIRED {
            // Both ways a request counts as inactive: unanswered, or consumed.
            if n % 2 == 0 {
                request(n, old, ApprovalRequestStatus::TimedOut, None)
            } else {
                request(n, old, ApprovalRequestStatus::Approved, Some(old))
            }
            .insert(&tx)
            .await
            .unwrap();
        }
        for n in 0..KEPT {
            request(n, now, ApprovalRequestStatus::TimedOut, None)
                .insert(&tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        assert_eq!(
            SessionApprovalRequest::Entity::find()
                .count(&db)
                .await
                .unwrap() as usize,
            EXPIRED + KEPT
        );

        cleanup_db(
            &db,
            &recordings,
            &Duration::from_secs(30 * 24 * 3600),
            &Duration::from_secs(30 * 24 * 3600),
        )
        .await
        .unwrap();

        let remaining = SessionApprovalRequest::Entity::find()
            .all(&db)
            .await
            .unwrap();
        assert_eq!(remaining.len(), KEPT);
        assert!(
            remaining
                .iter()
                .all(|r| r.started > old + time::Duration::days(1))
        );

        db.close().await.unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod sqlite_pool_tests {
    use std::time::Duration;

    use sea_orm::{ConnectionTrait, Statement, TransactionTrait};

    use super::*;

    async fn file_db() -> (DatabaseConnection, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("wg-pool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite:{}?mode=rwc", dir.join("db.sqlite3").display());
        let db = connect_to_sqlite(&url).await.unwrap();
        db.execute_unprepared("CREATE TABLE t (n INTEGER NOT NULL)")
            .await
            .unwrap();
        (db, dir)
    }

    fn insert(n: i64) -> Statement {
        Statement::from_sql_and_values(
            sea_orm::DbBackend::Sqlite,
            "INSERT INTO t (n) VALUES (?)",
            [n.into()],
        )
    }

    /// While one transaction holds the write lock and most of the pool is
    /// writers waiting it out, a read still gets a connection and answers:
    /// a stalled write must not turn into a failed login lookup.
    #[tokio::test]
    async fn unit_reads_get_through_while_writers_wait_out_a_held_lock() {
        let (db, dir) = file_db().await;

        let holder = db.begin().await.unwrap();
        holder.execute(insert(-1)).await.unwrap();

        let stalled = SQLITE_MAX_CONNECTIONS as i64 - 2;
        let writers = (0..stalled)
            .map(|n| {
                let db = db.clone();
                tokio::spawn(async move { db.execute(insert(n)).await })
            })
            .collect::<Vec<_>>();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let read = tokio::time::timeout(
            Duration::from_secs(5),
            db.query_one(Statement::from_string(
                sea_orm::DbBackend::Sqlite,
                "SELECT COUNT(*) AS c FROM t",
            )),
        )
        .await
        .expect("a read waited behind stalled writers")
        .unwrap()
        .unwrap();
        assert_eq!(row_count(&read), 0);

        holder.commit().await.unwrap();
        for writer in writers {
            writer.await.unwrap().unwrap();
        }
        let after = db
            .query_one(Statement::from_string(
                sea_orm::DbBackend::Sqlite,
                "SELECT COUNT(*) AS c FROM t",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row_count(&after), stalled + 1);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn row_count(row: &sea_orm::QueryResult) -> i64 {
        row.try_get::<i64>("", "c").unwrap()
    }

    /// A connection released with `foreign_keys` off (as a migration that
    /// toggles the pragma could leave it) is dropped, not reused: every
    /// connection the real pool hands out afterwards reads 1.
    #[tokio::test]
    async fn a_connection_released_with_foreign_keys_off_is_not_reused() {
        let dir = std::env::temp_dir().join(format!("wg-fkoff-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite:{}?mode=rwc", dir.join("db.sqlite3").display());
        let db = connect_to_sqlite(&url).await.unwrap();
        let pool = db.get_sqlite_connection_pool();

        let mut conn = pool.acquire().await.unwrap();
        sea_orm::sqlx::query("PRAGMA foreign_keys=OFF")
            .execute(&mut *conn)
            .await
            .unwrap();
        let off: i64 = sea_orm::sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(off, 0);
        assert!(!connection_is_clean(&mut conn).await.unwrap());
        drop(conn);

        // Hold every slot at once so the pool has to hand out all of its
        // connections, including any it kept from the one released above.
        let mut held = Vec::new();
        for _ in 0..SQLITE_MAX_CONNECTIONS {
            let mut c = pool.acquire().await.unwrap();
            let fk: i64 = sea_orm::sqlx::query_scalar("PRAGMA foreign_keys")
                .fetch_one(&mut *c)
                .await
                .unwrap();
            assert_eq!(fk, 1, "the pool handed out a connection with foreign keys off");
            held.push(c);
        }
        drop(held);
        drop(db);

        // The acquire path alone: a pool with only the `before_acquire` hook
        // keeps the connection released with foreign keys off, and must still
        // discard it on the next hand-out.
        use sea_orm::sqlx::sqlite::SqliteConnectOptions;
        let options = SqliteConnectOptions::new()
            .filename(dir.join("db.sqlite3"))
            .foreign_keys(true);
        let pool = sqlite_pool_options(None)
            .max_connections(1)
            .before_acquire(|conn, _meta| Box::pin(foreign_keys_are_on(conn)))
            .connect_with(options)
            .await
            .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        sea_orm::sqlx::query("PRAGMA foreign_keys=OFF")
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        let mut conn = pool.acquire().await.unwrap();
        let fk: i64 = sea_orm::sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(fk, 1, "before_acquire must discard a connection with foreign keys off");
        drop(conn);
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The pool enforces foreign keys, so deleting a user removes the key,
    /// password, SSO and OTP rows that belong to it (the schema's
    /// `ON DELETE CASCADE`) and leaves another user's rows alone. A revoked
    /// key must not outlive its user.
    #[tokio::test]
    async fn deleting_a_user_removes_its_credential_rows() {
        use sea_orm::ActiveModelTrait;
        use sea_orm::ActiveValue::Set;
        use warpgate_db_entities as entities;

        warpgate_db_entities::Parameters::set_config_migration_values(
            ConfigMigrationValues::default(),
        );
        let dir = std::env::temp_dir().join(format!("wg-fk-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite:{}?mode=rwc", dir.join("db.sqlite3").display());
        let db = connect_to_sqlite(&url).await.unwrap();
        migrate_database(&db).await.unwrap();

        let pragma = db
            .query_one(Statement::from_string(
                sea_orm::DbBackend::Sqlite,
                "PRAGMA foreign_keys",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pragma.try_get::<i64>("", "foreign_keys").unwrap(), 1);

        let mut ids = Vec::new();
        for name in ["gone", "kept"] {
            let user_id = uuid::Uuid::new_v4();
            entities::User::ActiveModel {
                id: Set(user_id),
                username: Set(name.into()),
                description: Set(String::new()),
                credential_policy: Set(serde_json::json!({})),
                rate_limit_bytes_per_second: Set(None),
                ldap_server_id: Set(None),
                ldap_object_uuid: Set(None),
                creator_user_id: Set(None),
                allowed_ip_ranges: Set(serde_json::Value::Null),
            }
            .insert(&db)
            .await
            .unwrap();
            entities::PublicKeyCredential::ActiveModel {
                id: Set(uuid::Uuid::new_v4()),
                user_id: Set(user_id),
                label: Set("key".into()),
                date_added: Set(None),
                last_used: Set(None),
                last_sso_at: Set(None),
                openssh_public_key: Set("ssh-ed25519 AAAA".into()),
            }
            .insert(&db)
            .await
            .unwrap();
            entities::PasswordCredential::ActiveModel {
                id: Set(uuid::Uuid::new_v4()),
                user_id: Set(user_id),
                argon_hash: Set("hash".into()),
            }
            .insert(&db)
            .await
            .unwrap();
            entities::SsoCredential::ActiveModel {
                id: Set(uuid::Uuid::new_v4()),
                user_id: Set(user_id),
                provider: Set(None),
                email: Set(format!("{name}@example.com")),
            }
            .insert(&db)
            .await
            .unwrap();
            entities::OtpCredential::ActiveModel {
                id: Set(uuid::Uuid::new_v4()),
                user_id: Set(user_id),
                secret_key: Set(vec![1, 2, 3]),
            }
            .insert(&db)
            .await
            .unwrap();
            ids.push(user_id);
        }

        async fn rows_of(db: &DatabaseConnection, user_id: uuid::Uuid) -> [u64; 4] {
            use sea_orm::PaginatorTrait;
            use warpgate_db_entities as entities;
            [
                entities::PublicKeyCredential::Entity::find()
                    .filter(entities::PublicKeyCredential::Column::UserId.eq(user_id))
                    .count(db)
                    .await
                    .unwrap(),
                entities::PasswordCredential::Entity::find()
                    .filter(entities::PasswordCredential::Column::UserId.eq(user_id))
                    .count(db)
                    .await
                    .unwrap(),
                entities::SsoCredential::Entity::find()
                    .filter(entities::SsoCredential::Column::UserId.eq(user_id))
                    .count(db)
                    .await
                    .unwrap(),
                entities::OtpCredential::Entity::find()
                    .filter(entities::OtpCredential::Column::UserId.eq(user_id))
                    .count(db)
                    .await
                    .unwrap(),
            ]
        }
        assert_eq!(rows_of(&db, ids[0]).await, [1, 1, 1, 1]);

        entities::User::Entity::delete_by_id(ids[0])
            .exec(&db)
            .await
            .unwrap();

        assert_eq!(rows_of(&db, ids[0]).await, [0, 0, 0, 0]);
        assert_eq!(rows_of(&db, ids[1]).await, [1, 1, 1, 1]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Start-up report on `http.access_role_name_prefixes`: a warning for each
/// username that matches no user (matched ignoring case). The entry limits
/// nobody until a user of that name exists, and the limit then applies from
/// the first request, so this is not a refusal to start. Returns how many
/// warnings were logged.
pub async fn report_access_role_name_prefixes(
    db: &DatabaseConnection,
    prefixes: &std::collections::BTreeMap<String, String>,
) -> Result<usize, DbErr> {
    let mut warned = 0;
    for name in prefixes.keys() {
        if User::Entity::find()
            .filter(User::Entity::username_eq_ci(name))
            .one(db)
            .await?
            .is_none()
        {
            warn!(
                username = %name,
                "http.access_role_name_prefixes lists a name that matches no user; the limit applies once a user of that name exists"
            );
            warned += 1;
        }
    }
    Ok(warned)
}

/// Start-up report on `http.api_token_service_users`: one info line naming the
/// listed users, a warning for each name that matches no user, and a warning
/// for each listed user that has a password, OTP or SSO credential (a service
/// user needs only its token). Needs the database. Returns how many warnings
/// were logged.
pub async fn report_api_token_service_users(
    db: &DatabaseConnection,
    names: &[String],
) -> Result<usize, DbErr> {
    if names.is_empty() {
        return Ok(0);
    }
    info!(users = ?names, "http.api_token_service_users: these users' API tokens keep their full admin permissions");
    let mut warned = 0;
    for name in names {
        let Some(user) = User::Entity::find()
            .filter(User::Column::Username.eq(name.as_str()))
            .one(db)
            .await?
        else {
            warn!(
                username = %name,
                "http.api_token_service_users lists a name that matches no user; the entry has no effect"
            );
            warned += 1;
            continue;
        };
        let has_pw = PasswordCredential::Entity::find()
            .filter(PasswordCredential::Column::UserId.eq(user.id))
            .one(db)
            .await?
            .is_some();
        let has_otp = OtpCredential::Entity::find()
            .filter(OtpCredential::Column::UserId.eq(user.id))
            .one(db)
            .await?
            .is_some();
        let has_sso = SsoCredential::Entity::find()
            .filter(SsoCredential::Column::UserId.eq(user.id))
            .one(db)
            .await?
            .is_some();
        if has_pw || has_otp || has_sso {
            warn!(
                username = %name,
                has_pw,
                has_otp,
                has_sso,
                "http.api_token_service_users lists a user with a password, OTP or SSO credential; a service user should have only its API token"
            );
            warned += 1;
        }
    }
    Ok(warned)
}

/// The most names a start-up line lists for one prefix.
const PREFIX_REPORT_NAME_LIMIT: usize = 20;

/// What already starts with a listed prefix: the access roles and target
/// groups whose names begin with it. A listed user may change all of them, so
/// an operator should look at them before listing the account.
#[derive(Debug, PartialEq, Eq)]
pub struct PrefixClaims {
    pub prefix: String,
    pub role_count: usize,
    pub role_names: Vec<String>,
    pub group_count: usize,
    pub group_names: Vec<String>,
}

/// The access roles and target groups that already carry each listed prefix
/// (case-sensitive `starts_with`, as the admin API applies it). Each prefix is
/// reported once, even when several users share it; at most 20 names of each
/// kind are returned, the counts are complete. Only prefixes with something
/// under them are returned.
pub async fn existing_names_under_prefixes(
    db: &DatabaseConnection,
    prefixes: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<PrefixClaims>, DbErr> {
    let distinct: std::collections::BTreeSet<&str> =
        prefixes.values().map(String::as_str).collect();
    if distinct.is_empty() {
        return Ok(vec![]);
    }
    let mut roles: Vec<String> = Role::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|role| role.name)
        .collect();
    roles.sort();
    let mut groups: Vec<String> = TargetGroup::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|group| group.name)
        .collect();
    groups.sort();
    let mut claims = vec![];
    for prefix in distinct {
        let matching = |names: &[String]| -> Vec<String> {
            names
                .iter()
                .filter(|name| name.starts_with(prefix))
                .cloned()
                .collect()
        };
        let role_names = matching(&roles);
        let group_names = matching(&groups);
        if role_names.is_empty() && group_names.is_empty() {
            continue;
        }
        claims.push(PrefixClaims {
            prefix: prefix.to_owned(),
            role_count: role_names.len(),
            group_count: group_names.len(),
            role_names: role_names
                .into_iter()
                .take(PREFIX_REPORT_NAME_LIMIT)
                .collect(),
            group_names: group_names
                .into_iter()
                .take(PREFIX_REPORT_NAME_LIMIT)
                .collect(),
        });
    }
    Ok(claims)
}

/// Start-up warning, once per listed prefix, for the access roles and target
/// groups that already start with it. Returns how many warnings were logged.
pub async fn report_names_under_access_role_name_prefixes(
    db: &DatabaseConnection,
    prefixes: &std::collections::BTreeMap<String, String>,
) -> Result<usize, DbErr> {
    let claims = existing_names_under_prefixes(db, prefixes).await?;
    for claim in &claims {
        warn!(
            prefix = %claim.prefix,
            access_roles = claim.role_count,
            access_role_names = ?claim.role_names,
            target_groups = claim.group_count,
            target_group_names = ?claim.group_names,
            "http.access_role_name_prefixes: these existing access roles and target groups already start with the prefix, so a user listed with it may change them; check them before listing the account"
        );
    }
    Ok(claims.len())
}

#[cfg(all(test, feature = "sqlite"))]
mod prefix_report_tests {
    use std::collections::BTreeMap;

    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database};
    use uuid::Uuid;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    #[tokio::test]
    async fn a_prefix_entry_naming_no_user_is_reported_ignoring_case() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        User::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set("Alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            creator_user_id: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
        }
        .insert(&db)
        .await
        .unwrap();

        let prefixes = BTreeMap::from([
            ("alice".to_owned(), "a-".to_owned()),
            ("ghost".to_owned(), "g-".to_owned()),
        ]);
        assert_eq!(
            report_access_role_name_prefixes(&db, &prefixes)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            report_access_role_name_prefixes(&db, &BTreeMap::new())
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn existing_roles_and_groups_under_a_prefix_are_found_once_per_prefix() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        for index in 0..25 {
            Role::ActiveModel {
                id: Set(Uuid::new_v4()),
                name: Set(format!("a-role-{index:02}")),
                description: Set(String::new()),
                is_default: Set(false),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        for name in ["b-role", "A-role"] {
            Role::ActiveModel {
                id: Set(Uuid::new_v4()),
                name: Set(name.into()),
                description: Set(String::new()),
                is_default: Set(false),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        TargetGroup::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set("a-group".into()),
            description: Set(String::new()),
            color: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        // Two users sharing a prefix are one report; "z-" has nothing under it.
        let prefixes = BTreeMap::from([
            ("one".to_owned(), "a-".to_owned()),
            ("two".to_owned(), "a-".to_owned()),
            ("three".to_owned(), "z-".to_owned()),
        ]);
        let claims = existing_names_under_prefixes(&db, &prefixes).await.unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].prefix, "a-");
        assert_eq!(claims[0].role_count, 25);
        assert_eq!(claims[0].role_names.len(), 20);
        assert_eq!(claims[0].role_names[0], "a-role-00");
        assert_eq!(claims[0].group_names, vec!["a-group".to_owned()]);
        assert_eq!(
            report_names_under_access_role_name_prefixes(&db, &prefixes)
                .await
                .unwrap(),
            1
        );
        assert!(
            existing_names_under_prefixes(&db, &BTreeMap::new())
                .await
                .unwrap()
                .is_empty()
        );
    }
}
