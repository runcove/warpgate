use sea_orm::DatabaseTransaction;
use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::helpers::hash::hash_secret;
use warpgate_common::{Secret, WarpgateError};

#[derive(Debug, PartialEq, Eq, Clone, Copy, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(16))")]
pub enum TicketOrigin {
    #[sea_orm(string_value = "admin_issued")]
    AdminIssued,
    /// Requested via self-service
    #[sea_orm(string_value = "admin_approved")]
    AdminApproved,
    /// Requested via self-service and autoapproved
    #[sea_orm(string_value = "role_access")]
    RoleAccess,
}

impl TicketOrigin {
    pub fn is_self_service(self) -> bool {
        self != Self::AdminIssued
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "tickets")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub secret_hash: String,
    pub user_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub description: String,
    pub target_id: Uuid,
    pub uses_left: Option<i16>,
    pub origin: TicketOrigin,
    pub expiry: Option<OffsetDateTime>,
    pub created: OffsetDateTime,
}

impl Model {
    /// Whether the ticket has expired at `now`. A ticket is still valid at
    /// the instant of its expiry and expired after it, which is the line the
    /// expiry sweep draws too (`expiry < now`).
    pub fn expired_at(&self, now: OffsetDateTime) -> bool {
        self.expiry.is_some_and(|expiry| expiry < now)
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::TargetSession::Entity")]
    TargetSessions,
    #[sea_orm(
        belongs_to = "super::User::Entity",
        from = "Column::UserId",
        to = "super::User::Column::Id"
    )]
    User,
    #[sea_orm(
        belongs_to = "super::Target::Entity",
        from = "Column::TargetId",
        to = "super::Target::Column::Id"
    )]
    Target,
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}

impl Related<super::Target::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Target.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

/// Locks a ticket row for the rest of the transaction and returns it, or
/// `None` when it is gone. Deleting a ticket and registering a session that
/// the ticket admitted both take this lock, so one sees the other's result.
///
/// The no-op update is deliberate, as in [`super::UserSession::lock_for_update`]:
/// PostgreSQL/MySQL take a row lock, while SQLite takes the transaction's
/// write lock.
pub async fn lock_for_update(
    transaction: &DatabaseTransaction,
    id: Uuid,
) -> Result<Option<Model>, WarpgateError> {
    Entity::update_many()
        .col_expr(Column::Created, Expr::col(Column::Created).into())
        .filter(Column::Id.eq(id))
        .exec(transaction)
        .await?;
    Ok(Entity::find_by_id(id).one(transaction).await?)
}

/// [`lock_for_update`] for every ticket of a target, for deleting the target.
/// Take it before anything else in the transaction, so that it and a single
/// ticket delete lock in the same order.
pub async fn lock_all_for_target(
    transaction: &DatabaseTransaction,
    target_id: Uuid,
) -> Result<(), WarpgateError> {
    Entity::update_many()
        .col_expr(Column::Created, Expr::col(Column::Created).into())
        .filter(Column::TargetId.eq(target_id))
        .exec(transaction)
        .await?;
    Ok(())
}

/// [`lock_for_update`] for every ticket of a user, for deleting the user.
/// Take it right after the user's own row is locked
/// ([`super::User::lock_for_update`]) and before anything else in the
/// transaction, as for a target delete.
pub async fn lock_all_for_user(
    transaction: &DatabaseTransaction,
    user_id: Uuid,
) -> Result<(), WarpgateError> {
    Entity::update_many()
        .col_expr(Column::Created, Expr::col(Column::Created).into())
        .filter(Column::UserId.eq(user_id))
        .exec(transaction)
        .await?;
    Ok(())
}

/// Atomic use spend
///
/// WarpgateError::InvalidTicket = no uses left
pub async fn spend_use(db: &DatabaseConnection, ticket_id: Uuid) -> Result<(), WarpgateError> {
    let ticket = Entity::find_by_id(ticket_id).one(db).await?;
    let Some(ticket) = ticket else {
        return Err(WarpgateError::InvalidTicket(ticket_id));
    };
    if ticket.uses_left.is_none() {
        return Ok(());
    }
    let spent = Entity::update_many()
        .col_expr(Column::UsesLeft, Expr::col(Column::UsesLeft).sub(1))
        .filter(Column::Id.eq(ticket_id))
        .filter(Column::UsesLeft.gt(0))
        .exec(db)
        .await?;
    if spent.rows_affected == 0 {
        return Err(WarpgateError::InvalidTicket(ticket_id));
    }
    Ok(())
}

pub async fn refund_use(db: &DatabaseConnection, ticket_id: Uuid) -> Result<(), WarpgateError> {
    Entity::update_many()
        .col_expr(Column::UsesLeft, Expr::col(Column::UsesLeft).add(1))
        .filter(Column::Id.eq(ticket_id))
        .filter(Column::UsesLeft.is_not_null())
        .exec(db)
        .await?;
    Ok(())
}

pub async fn for_secret(
    db: &DatabaseConnection,
    secret: &Secret<String>,
) -> Result<Option<Uuid>, WarpgateError> {
    Ok(owner_for_secret(db, secret).await?.map(|(id, _)| id))
}

/// The ticket id and the id of the user it was issued to, for a secret, without
/// spending a use.
pub async fn owner_for_secret(
    db: &DatabaseConnection,
    secret: &Secret<String>,
) -> Result<Option<(Uuid, Uuid)>, WarpgateError> {
    Ok(Entity::find()
        .filter(Column::SecretHash.eq(hash_secret(secret.expose_secret())))
        .one(db)
        .await?
        .map(|ticket| (ticket.id, ticket.user_id)))
}

/// The origin of the ticket with this id, `None` when there is no such ticket
/// any more.
pub async fn origin_by_id(
    db: &DatabaseConnection,
    ticket_id: Uuid,
) -> Result<Option<TicketOrigin>, WarpgateError> {
    Ok(Entity::find_by_id(ticket_id)
        .one(db)
        .await?
        .map(|ticket| ticket.origin))
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    fn ticket(expiry: Option<OffsetDateTime>) -> Model {
        Model {
            id: Uuid::new_v4(),
            secret_hash: String::new(),
            user_id: Uuid::new_v4(),
            description: String::new(),
            target_id: Uuid::new_v4(),
            uses_left: None,
            origin: TicketOrigin::AdminIssued,
            expiry,
            created: OffsetDateTime::UNIX_EPOCH,
        }
    }

    /// A ticket is valid up to and at its expiry instant and expired after
    /// it, as in the expiry sweep; one without an expiry never expires.
    #[test]
    fn a_ticket_is_valid_at_its_expiry_instant() {
        let now = OffsetDateTime::now_utc();
        let second = Duration::seconds(1);
        assert!(!ticket(None).expired_at(now));
        assert!(!ticket(Some(now + second)).expired_at(now));
        assert!(!ticket(Some(now)).expired_at(now));
        assert!(ticket(Some(now - second)).expired_at(now));
    }
}
