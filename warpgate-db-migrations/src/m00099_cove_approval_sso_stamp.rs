use sea_orm_migration::prelude::*;

/// The SSO stamp of the web session that decided a session approval, carried
/// on the request row so whichever node holds the waiting login can tell a
/// fresh sign-in from a stale one (an SSH step-up accepts only the former).
#[derive(DeriveMigrationName)]
pub struct Migration;

const TABLE: &str = "session_approval_requests";
const COLUMN: &str = "resolved_sso_at";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new(TABLE))
                    .add_column(
                        ColumnDef::new(Alias::new(COLUMN))
                            .timestamp_with_time_zone()
                            .null(),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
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
