use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

/// The browser session that a web terminal or desktop was opened from
/// (`opened_from`), which it ends with. Empty for every other session, and for
/// those recorded before this migration. And whether a session that has ended was
/// closed (`closed`), empty for one that ended by itself.
///
/// `opened_from` is no foreign key: old rows are deleted by their own age, whatever
/// refers to them, and SQLite could not drop the column again.
///
/// The index holds the open sessions only. MySQL has no partial indexes, so it
/// gets an ordinary one that leads with `ended`, as in m00089. That order also
/// keeps sign-outs that run side by side out of each other's way: a row that
/// ends moves to the end of the index, away from the range of open rows that a
/// locking read of another sign-out holds.
#[derive(DeriveMigrationName)]
pub struct Migration;

const TABLE: &str = "user_sessions";
const OPENED_FROM: &str = "opened_from";
const COLUMNS: [&str; 2] = [OPENED_FROM, "closed"];
const INDEX: &str = "idx_user_sessions_open_by_opened_from";

/// What a statement needs to know before it runs again: whether `column` is there.
async fn has_column(db: &impl ConnectionTrait, column: &str) -> Result<bool, DbErr> {
    let backend = db.get_database_backend();
    let columns = match backend {
        DbBackend::Sqlite => format!("SELECT 1 FROM pragma_table_info('{TABLE}') WHERE name"),
        DbBackend::MySql | DbBackend::Postgres => {
            let schema = if backend == DbBackend::MySql {
                "DATABASE()"
            } else {
                "CURRENT_SCHEMA()"
            };
            format!(
                "SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = {schema} AND table_name = '{TABLE}' \
                 AND column_name"
            )
        }
        backend => {
            return Err(DbErr::Migration(format!(
                "unsupported database backend: {backend:?}"
            )));
        }
    };
    let found = db
        .query_one_raw(Statement::from_string(
            backend,
            format!("{columns} = '{column}'"),
        ))
        .await?;
    Ok(found.is_some())
}

/// Whether the index is there, on MySQL, which has no `IF [NOT] EXISTS` for one.
async fn mysql_has_index(db: &impl ConnectionTrait) -> Result<bool, DbErr> {
    let found = db
        .query_one_raw(Statement::from_string(
            DbBackend::MySql,
            format!(
                "SELECT 1 FROM information_schema.statistics \
                 WHERE table_schema = DATABASE() AND index_name = '{INDEX}' LIMIT 1"
            ),
        ))
        .await?;
    Ok(found.is_some())
}

// Both directions are safe to re-run. On MySQL a crash can leave some of it, or
// all of it, done with that unrecorded. PostgreSQL and SQLite run a migration
// in a transaction (SQLite's is in `run_maybe_in_tx`).
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        for column in COLUMNS {
            if has_column(db, column).await? {
                continue;
            }
            let mut definition = ColumnDef::new(Alias::new(column));
            if column == OPENED_FROM {
                definition.uuid();
            } else {
                definition.boolean();
            }
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(TABLE))
                        .add_column(definition.null())
                        .to_owned(),
                )
                .await?;
        }
        if manager.get_database_backend() != DbBackend::MySql {
            db.execute_unprepared(&format!(
                "CREATE INDEX IF NOT EXISTS {INDEX} ON {TABLE} ({OPENED_FROM}) \
                 WHERE ended IS NULL"
            ))
            .await?;
        } else if !mysql_has_index(db).await? {
            db.execute_unprepared(&format!(
                "CREATE INDEX {INDEX} ON {TABLE} (ended, {OPENED_FROM})"
            ))
            .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // First: SQLite drops no column that an index uses.
        if manager.get_database_backend() != DbBackend::MySql {
            db.execute_unprepared(&format!("DROP INDEX IF EXISTS {INDEX}"))
                .await?;
        } else if mysql_has_index(db).await? {
            db.execute_unprepared(&format!("DROP INDEX {INDEX} ON {TABLE}"))
                .await?;
        }
        // One statement each: SQLite drops one column at a time.
        for column in COLUMNS.into_iter().rev() {
            if !has_column(db, column).await? {
                continue;
            }
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(TABLE))
                        .drop_column(Alias::new(column))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
