use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::helpers::username::username_eq_ci;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "user_lockouts")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,

    /// Username that is locked (unique constraint)
    #[sea_orm(unique)]
    pub username: String,

    /// When the lockout started
    pub locked_at: OffsetDateTime,

    /// When the lockout expires (None = manual unlock required)
    pub expires_at: Option<OffsetDateTime>,

    /// Reason for the lockout
    pub reason: String,

    /// Number of failed attempts that triggered this lockout
    pub failed_attempt_count: i32,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Entity {
    /// The lockout rows for `username`, active or not. Usernames are
    /// case-insensitive; rows are matched the same way authentication resolves
    /// the account ([`username_eq_ci`]), so lockout can't be sidestepped by
    /// varying the case of the username. Only existing accounts are ever
    /// locked, so the table stays small enough to read whole.
    pub async fn find_by_username<C: ConnectionTrait>(
        db: &C,
        username: &str,
    ) -> Result<Vec<Model>, DbErr> {
        let mut lockouts = Self::find().all(db).await?;
        lockouts.retain(|lockout| username_eq_ci(&lockout.username, username));
        Ok(lockouts)
    }
}
