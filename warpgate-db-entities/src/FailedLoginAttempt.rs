use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{ExprTrait, Func};
use sea_orm::{Condition, QuerySelect, Select};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::helpers::username::{username_eq_ci, username_key};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "failed_login_attempts")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,

    /// Username that was attempted (may not exist), as its [`username_key`]
    pub username: String,

    /// Remote IP address of the client
    pub remote_ip: String,

    /// Protocol used: "ssh", "http", "mysql", "postgres"
    pub protocol: String,

    /// Credential type attempted: "password", "otp", "publickey"
    pub credential_type: String,

    /// When the attempt occurred
    pub timestamp: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

/// Rows written per statement, below every database's limit on parameters.
const BATCH: usize = 500;

impl Entity {
    /// Narrows `attempts` to those the database takes for `username`, which can
    /// be more than it stands for ([`username_key`] says why). `lower()` is for
    /// rows stored as they were typed.
    pub fn narrow_to_username(attempts: Select<Self>, username: &str) -> Select<Self> {
        let key = username_key(username);
        attempts.filter(
            Condition::any()
                .add(Column::Username.eq(key.as_str()))
                .add(Expr::expr(Func::lower(Expr::col(Column::Username))).eq(key.as_str())),
        )
    }

    /// The ids of the attempts among `attempts` made for `username`.
    ///
    /// Usernames are case-insensitive; attempts against an account are matched
    /// the same way authentication resolves it, so the per-user lockout
    /// threshold can't be sidestepped by rotating the case of the username.
    pub async fn ids_for_username<C: ConnectionTrait>(
        db: &C,
        attempts: Select<Self>,
        username: &str,
    ) -> Result<Vec<Uuid>, DbErr> {
        Ok(Self::narrow_to_username(attempts, username)
            .select_only()
            .column(Column::Id)
            .column(Column::Username)
            .into_tuple::<(Uuid, String)>()
            .all(db)
            .await?
            .into_iter()
            .filter(|(_, name)| username_eq_ci(name, username))
            .map(|(id, _)| id)
            .collect())
    }

    /// Deletes the attempts among `attempts` made for `username`.
    pub async fn delete_for_username<C: ConnectionTrait>(
        db: &C,
        attempts: Select<Self>,
        username: &str,
    ) -> Result<(), DbErr> {
        let ids = Self::ids_for_username(db, attempts, username).await?;
        for batch in ids.chunks(BATCH) {
            Self::delete_many()
                .filter(Column::Id.is_in(batch.iter().copied()))
                .exec(db)
                .await?;
        }
        Ok(())
    }

    /// Counts the attempts made for `username` towards `new_key`, a
    /// [`username_key`], from now on.
    pub async fn rename<C: ConnectionTrait>(
        db: &C,
        username: &str,
        new_key: &str,
    ) -> Result<(), DbErr> {
        let ids = Self::ids_for_username(db, Self::find(), username).await?;
        for batch in ids.chunks(BATCH) {
            Self::update_many()
                .col_expr(Column::Username, Expr::value(new_key))
                .filter(Column::Id.is_in(batch.iter().copied()))
                .exec(db)
                .await?;
        }
        Ok(())
    }
}
