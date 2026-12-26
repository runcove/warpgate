use sea_orm::ConnectionTrait;
use sea_orm_migration::prelude::*;

/// When each browser session signed in, which its fixed lifetime
/// (`http.session_lifetime`) counts from, on the stored session and on the
/// target-host handoff that carries it to a bound host's session.
///
/// A stored session that is already signed in gets its user session's start
/// time, which is no later than its sign-in: such a session ends no later
/// than the lifetime after that.
#[derive(DeriveMigrationName)]
pub struct Migration;

const COLUMN: &str = "signed_in_at";
const TABLES: [&str; 2] = ["http_sessions", "cove_http_handoffs"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in TABLES {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .add_column(
                            ColumnDef::new(Alias::new(COLUMN))
                                .timestamp_with_time_zone()
                                .null(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        manager.get_connection().execute_unprepared(
            "UPDATE http_sessions SET signed_in_at = \
             (SELECT started FROM user_sessions WHERE user_sessions.id = http_sessions.user_session_id) \
             WHERE user_session_id IS NOT NULL AND signed_in_at IS NULL",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in TABLES {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .drop_column(Alias::new(COLUMN))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
