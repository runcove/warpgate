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

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Safe to re-run. Only PostgreSQL wraps a migration in a transaction, so
        // on SQLite and MySQL a crash can leave a column, or all of it, in place
        // with the migration unrecorded.
        let db = manager.get_connection();
        let backend = manager.get_database_backend();
        let (columns, create_index) = match backend {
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
                         AND column_name"
                    ),
                    (!has_index)
                        .then(|| format!("CREATE INDEX {INDEX} ON {TABLE} (ended, {OPENED_FROM})")),
                )
            }
            DbBackend::Postgres | DbBackend::Sqlite => (
                if backend == DbBackend::Sqlite {
                    format!("SELECT 1 FROM pragma_table_info('{TABLE}') WHERE name")
                } else {
                    format!(
                        "SELECT 1 FROM information_schema.columns \
                         WHERE table_schema = CURRENT_SCHEMA() AND table_name = '{TABLE}' \
                         AND column_name"
                    )
                },
                Some(format!(
                    "CREATE INDEX IF NOT EXISTS {INDEX} ON {TABLE} ({OPENED_FROM}) \
                     WHERE ended IS NULL"
                )),
            ),
            backend => {
                return Err(DbErr::Migration(format!(
                    "unsupported database backend: {backend:?}"
                )));
            }
        };
        for column in COLUMNS {
            if db
                .query_one_raw(Statement::from_string(
                    backend,
                    format!("{columns} = '{column}'"),
                ))
                .await?
                .is_none()
            {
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
        // One statement each: SQLite drops one column at a time.
        for column in COLUMNS.into_iter().rev() {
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
