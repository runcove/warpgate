use poem_openapi::Object;
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{ExprTrait, IntoIden, Query, SelectStatement};
use sea_orm::{Condition, ConnectionTrait, DatabaseBackend, DatabaseTransaction};
use serde::Serialize;
use time::OffsetDateTime;
use warpgate_common::{RoleId, TargetId, UserId};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "user_roles")]
#[oai(rename = "UserRoleAssignment")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: UserId,
    #[sea_orm(primary_key, auto_increment = false)]
    pub role_id: RoleId,
    /// When this role assignment was granted
    pub granted_at: Option<OffsetDateTime>,
    /// When this role assignment expires (null = never)
    pub expires_at: Option<OffsetDateTime>,
    /// When this role assignment was revoked (null = not revoked)
    pub revoked_at: Option<OffsetDateTime>,
}

impl Model {
    pub fn expired(&self) -> bool {
        self.expires_at
            .is_some_and(|expires_at| expires_at <= OffsetDateTime::now_utc())
    }
    pub fn active(&self) -> bool {
        self.revoked_at.is_none() && !self.expired()
    }
}

impl Entity {
    /// Matches assignments that are neither revoked nor past their expiry.
    /// `table` qualifies the columns so this also holds for joined or aliased
    /// uses of `user_roles`.
    pub fn active_condition(table: DynIden) -> Condition {
        Condition::all()
            .add(Expr::col((table.clone(), Column::RevokedAt)).is_null())
            .add(
                Expr::col((table.clone(), Column::ExpiresAt))
                    .is_null()
                    .or(Expr::col((table, Column::ExpiresAt)).gt(OffsetDateTime::now_utc())),
            )
    }

    pub fn find_active() -> Select<Self> {
        Self::find().filter(Self::active_condition(Self.into_iden()))
    }

    /// Whether `user_id` holds an active role that grants `target_id`, read
    /// with a row lock held until `transaction` completes.
    ///
    /// On PostgreSQL/MySQL/MariaDB the lock makes a concurrent revoke (an
    /// update of the `user_roles` row) or removal of the role from the target
    /// (a delete of the `target_roles` row) wait for `transaction`, so
    /// whatever it triggers afterwards finds what `transaction` wrote.
    ///
    /// Expiry is the exception: no write marks it, so the lock does not
    /// order it. The select leaves expiry out and the time is read only once
    /// the lock is held (the wait can last as long as the backend's lock
    /// timeout, 50 s on MySQL, longer than the expiry sweep's window); a
    /// grant is active while `expires_at` is unset or after that time, as in
    /// [`Self::active_condition`].
    ///
    /// The lock is shared (`FOR SHARE`) on PostgreSQL. It is exclusive
    /// (`FOR UPDATE`) on MySQL and MariaDB: sea-query prints a shared lock as
    /// `FOR SHARE` for both, which MariaDB does not accept, while `FOR UPDATE`
    /// is valid on both. The lock also covers the `target_roles` row, which
    /// every user opening that target through that role locks, so on MySQL
    /// and MariaDB those opens wait for each other until commit; the cost is
    /// throughput on a busy shared target, not correctness.
    ///
    /// SQLite has no row locks and sea-query drops the clause; there the
    /// caller must already hold the database write lock (a prior write in
    /// `transaction`), which keeps every other writer out until commit.
    pub async fn has_active_access_locked(
        transaction: &DatabaseTransaction,
        user_id: UserId,
        target_id: TargetId,
    ) -> Result<bool, DbErr> {
        Self::has_active_access_locked_at(transaction, user_id, target_id, OffsetDateTime::now_utc)
            .await
    }

    /// [`Self::has_active_access_locked`] with the clock given, called once
    /// the locked select has returned. A test uses it to put the time after
    /// an expiry the select could not have seen.
    pub async fn has_active_access_locked_at(
        transaction: &DatabaseTransaction,
        user_id: UserId,
        target_id: TargetId,
        clock: impl FnOnce() -> OffsetDateTime,
    ) -> Result<bool, DbErr> {
        let backend = transaction.get_database_backend();
        let query = Self::active_access_locked_statement(backend, user_id, target_id);
        let rows = transaction.query_all(&query).await?;
        let expiries = rows
            .iter()
            .map(|row| row.try_get_by_index::<Option<OffsetDateTime>>(0))
            .collect::<Result<Vec<_>, _>>()?;
        // After the select: see above.
        Ok(any_unexpired(expiries, clock()))
    }

    /// The select behind [`Self::has_active_access_locked`], with the row-lock
    /// clause `backend` needs. It returns each unrevoked grant's `expires_at`;
    /// expiry is judged by the caller against a time read after the lock.
    fn active_access_locked_statement(
        backend: DatabaseBackend,
        user_id: UserId,
        target_id: TargetId,
    ) -> SelectStatement {
        use crate::TargetRoleAssignment;

        let mut query = Query::select();
        query
            .column((Entity, Column::ExpiresAt))
            .from(Entity)
            .inner_join(
                TargetRoleAssignment::Entity,
                Expr::col((Entity, Column::RoleId)).equals((
                    TargetRoleAssignment::Entity,
                    TargetRoleAssignment::Column::RoleId,
                )),
            )
            .and_where(Expr::col((Entity, Column::RevokedAt)).is_null())
            .and_where(Expr::col((Entity, Column::UserId)).eq(user_id))
            .and_where(
                Expr::col((
                    TargetRoleAssignment::Entity,
                    TargetRoleAssignment::Column::TargetId,
                ))
                .eq(target_id),
            );
        match backend {
            DatabaseBackend::Postgres => {
                query.lock_shared();
            }
            DatabaseBackend::MySql => {
                query.lock_exclusive();
            }
            // SQLite has no row locks: sea-query leaves the clause out. The enum
            // is open-ended, so another backend would land here too.
            _ => {}
        }
        query
    }

    pub async fn idempotent_grant<C: ConnectionTrait>(
        db: &C,
        user_id: UserId,
        role_id: RoleId,
        expires_at: Option<OffsetDateTime>,
    ) -> Result<Model, DbErr> {
        let existing = Self::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::RoleId.eq(role_id))
            .one(db)
            .await?;

        let now = OffsetDateTime::now_utc();

        Ok(if let Some(existing) = existing {
            if existing.active() {
                return Ok(existing);
            }
            // Re-activate a revoked/expired assignment
            let mut model: ActiveModel = existing.into();
            model.granted_at = Set(Some(now));
            model.expires_at = Set(expires_at);
            model.revoked_at = Set(None);
            model.update(db).await?
        } else {
            let values = ActiveModel {
                user_id: Set(user_id),
                role_id: Set(role_id),
                granted_at: Set(Some(now)),
                expires_at: Set(expires_at),
                revoked_at: Set(None),
            };
            values.insert(db).await?
        })
    }
}

/// Whether any of the grants with these expiries is unexpired at `now`: one
/// with no expiry, or one expiring after `now` (a grant is expired at its
/// expiry instant, as in [`Model::expired`]).
fn any_unexpired(
    expiries: impl IntoIterator<Item = Option<OffsetDateTime>>,
    now: OffsetDateTime,
) -> bool {
    expiries
        .into_iter()
        .any(|expires_at| expires_at.is_none_or(|expires_at| expires_at > now))
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    User,
    Role,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::User => Entity::belongs_to(super::User::Entity)
                .from(Column::UserId)
                .to(super::User::Column::Id)
                .into(),
            Self::Role => Entity::belongs_to(super::Role::Entity)
                .from(Column::RoleId)
                .to(super::Role::Column::Id)
                .into(),
        }
    }
}

impl ActiveModelBehavior for ActiveModel {}

#[cfg(test)]
mod tests {
    use sea_orm::{DbBackend, QueryTrait, Related};
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;
    use warpgate_common::{TargetId, UserId};

    use super::{Entity, any_unexpired};

    /// Traversing users <-> roles must not surface revoked or expired grants,
    /// or the admin UI would disagree with what authorization allows.
    #[test]
    fn related_queries_exclude_inactive_assignments() {
        let queries = [
            <crate::Role::Entity as Related<crate::User::Entity>>::find_related()
                .build(DbBackend::Sqlite)
                .to_string(),
            <crate::User::Entity as Related<crate::Role::Entity>>::find_related()
                .build(DbBackend::Sqlite)
                .to_string(),
        ];
        for sql in queries {
            assert!(
                sql.contains(r#""user_roles"."revoked_at" IS NULL"#),
                "{sql}"
            );
            assert!(
                sql.contains(r#""user_roles"."expires_at" IS NULL"#),
                "{sql}"
            );
        }
    }

    /// The row lock must be the one each backend accepts: shared on
    /// PostgreSQL, exclusive on MySQL/MariaDB (which reject sea-query's
    /// `FOR SHARE`), none on SQLite.
    #[test]
    fn locked_access_statement_uses_each_backends_lock() {
        let user_id = UserId(Uuid::nil());
        let target_id = TargetId(Uuid::nil());
        let sql = |backend: DbBackend| {
            let stmt = Entity::active_access_locked_statement(backend, user_id, target_id);
            backend.build(&stmt).to_string()
        };

        let mysql = sql(DbBackend::MySql);
        assert!(mysql.contains("FOR UPDATE"), "{mysql}");
        assert!(!mysql.contains("FOR SHARE"), "{mysql}");

        let postgres = sql(DbBackend::Postgres);
        assert!(postgres.contains("FOR SHARE"), "{postgres}");
        assert!(!postgres.contains("FOR UPDATE"), "{postgres}");

        let sqlite = sql(DbBackend::Sqlite);
        assert!(!sqlite.contains("FOR SHARE"), "{sqlite}");
        assert!(!sqlite.contains("FOR UPDATE"), "{sqlite}");
    }

    /// A grant is expired at its expiry instant, not after it; one with no
    /// expiry never is.
    #[test]
    fn a_grant_expires_at_its_expiry_instant() {
        let now = OffsetDateTime::now_utc();
        let second = Duration::seconds(1);
        assert!(any_unexpired([None], now));
        assert!(any_unexpired([Some(now + second)], now));
        assert!(!any_unexpired([Some(now)], now));
        assert!(!any_unexpired([Some(now - second)], now));
        assert!(!any_unexpired([], now));
        assert!(any_unexpired([Some(now - second), None], now));
    }
}
