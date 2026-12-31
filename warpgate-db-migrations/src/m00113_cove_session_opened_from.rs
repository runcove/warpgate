use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

/// The browser session that a web terminal or desktop was opened from
/// (`opened_from`), which it ends with. Empty for every other session, and for
/// those recorded before this migration.
///
/// There is no foreign key: old rows are deleted by their own age, whatever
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
const COLUMN: &str = "opened_from";
const INDEX: &str = "idx_user_sessions_open_by_opened_from";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Safe to re-run. Only PostgreSQL wraps a migration in a transaction, so
        // on SQLite and MySQL a crash can leave the column, or both, in place
        // with the migration unrecorded.
        let db = manager.get_connection();
        let backend = manager.get_database_backend();
        let (has_column, create_index) = match backend {
            DbBackend::MySql => {
                let has_index = db
                    .query_one_raw(Statement::from_string(
                        backend,
                        format!(
                            "SELECT 1 FROM information_schema.statistics \
                             WHERE table_schema = DATABASE() AND index_name = '{INDEX}' LIMIT 1"
                        ),
                    ))
                    .await?
                    .is_some();
                (
                    format!(
                        "SELECT 1 FROM information_schema.columns \
                         WHERE table_schema = DATABASE() AND table_name = '{TABLE}' \
                         AND column_name = '{COLUMN}'"
                    ),
                    (!has_index)
                        .then(|| format!("CREATE INDEX {INDEX} ON {TABLE} (ended, {COLUMN})")),
                )
            }
            DbBackend::Postgres | DbBackend::Sqlite => (
                if backend == DbBackend::Sqlite {
                    format!("SELECT 1 FROM pragma_table_info('{TABLE}') WHERE name = '{COLUMN}'")
                } else {
                    format!(
                        "SELECT 1 FROM information_schema.columns \
                         WHERE table_schema = CURRENT_SCHEMA() AND table_name = '{TABLE}' \
                         AND column_name = '{COLUMN}'"
                    )
                },
                Some(format!(
                    "CREATE INDEX IF NOT EXISTS {INDEX} ON {TABLE} ({COLUMN}) WHERE ended IS NULL"
                )),
            ),
            backend => {
                return Err(DbErr::Migration(format!(
                    "unsupported database backend: {backend:?}"
                )));
            }
        };
        if db
            .query_one_raw(Statement::from_string(backend, has_column))
            .await?
            .is_none()
        {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(TABLE))
                        .add_column(ColumnDef::new(Alias::new(COLUMN)).uuid().null())
                        .to_owned(),
                )
                .await?;
        }
        if let Some(sql) = create_index {
            db.execute_unprepared(&sql).await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // First: SQLite drops no column that an index uses.
        manager
            .drop_index(
                Index::drop()
                    .name(INDEX)
                    .table(Alias::new(TABLE))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new(TABLE))
                    .drop_column(Alias::new(COLUMN))
                    .to_owned(),
            )
            .await
    }
}
