use sea_orm_migration::prelude::*;

const TABLES: [&str; 2] = ["targets", "users"];
const COLUMN: &str = "creator_user_id";

/// The user that created a target or a user through the admin API, by id (a
/// rename, or a user recreated under the same name, does not inherit it).
/// Null for a row made by the admin token, by config sync, from the command
/// line, or before this column existed; no backfill.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in TABLES {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .add_column(ColumnDef::new(Alias::new(COLUMN)).uuid().null())
                        .to_owned(),
                )
                .await?;
        }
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
