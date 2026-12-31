use sea_orm::entity::prelude::*;
use sea_orm::sea_query::Expr;
use sea_orm::{ActiveValue, DatabaseTransaction, QuerySelect};
use time::OffsetDateTime;
use warpgate_common::{NodeId, UserId, UserSessionId, WarpgateError};

use crate::{TargetSession, begin_write};

/// A top level session object, one per protocol login.
/// This is what WarpgateServerHandle corresponds to
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "user_sessions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: UserSessionId,
    pub username: Option<String>,
    pub user_id: Option<UserId>,
    pub remote_address: String,
    pub started: OffsetDateTime,
    pub ended: Option<OffsetDateTime>,
    pub protocol: String,
    pub node_id: Option<NodeId>,
    /// The node where this session's `AuthState` exists in runtime,
    /// all login requests are cluster-forwarded until login is completed
    pub auth_state_node_id: Option<NodeId>,
    /// The browser session this one was opened from, as a web terminal or
    /// desktop is. It ends with that one ([`mark_ended_in_transaction`]).
    /// `None` for a session that stands on its own
    pub opened_from: Option<UserSessionId>,
    /// Set with `ended` when the session was closed: by somebody, by a clean-up, or
    /// with the session it was opened from. `None` for one that ended by itself, which
    /// may have a last message that says why, and for one ended by an older release.
    pub closed: Option<bool>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    TargetSessions,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::TargetSessions => Entity::has_many(super::TargetSession::Entity)
                .from(Column::Id)
                .to(super::TargetSession::Column::UserSessionId)
                .into(),
        }
    }
}

impl Related<super::TargetSession::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::TargetSessions.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

/// The target sessions that ended with a user session, and the sessions opened
/// from it that ended too. After the commit the caller logs them and closes the
/// approval requests of each session
#[must_use]
pub struct EndedTargetSessions {
    pub id: UserSessionId,
    pub children: Vec<TargetSession::Model>,
    pub user_id: Option<UserId>,
    pub username: Option<String>,
    pub opened: Vec<Self>,
}

impl EndedTargetSessions {
    const fn none(id: UserSessionId) -> Self {
        Self {
            id,
            children: vec![],
            user_id: None,
            username: None,
            opened: vec![],
        }
    }
}

/// Locks a user-session row until `transaction` completes.
///
/// The no-op update is deliberate: PostgreSQL/MySQL take a row lock, while
/// SQLite takes the transaction's write lock. A plain `FOR UPDATE` would be a
/// no-op on SQLite and would not serialize session backing and target changes.
pub async fn lock_for_update(
    transaction: &DatabaseTransaction,
    id: UserSessionId,
) -> Result<Option<Model>, WarpgateError> {
    Entity::update_many()
        .col_expr(Column::Started, Expr::col(Column::Started))
        .filter(Column::Id.eq(id))
        .exec(transaction)
        .await?;
    Ok(Entity::find_by_id(id).one(transaction).await?)
}

/// Records `session` as opened from the session `opened_from`, or refuses with
/// [`WarpgateError::UserSessionEnded`] if that one has ended.
///
/// The row of that one is locked until this commits: a close of it has either
/// committed before, and this is refused, or waits and then ends `session` too.
pub async fn insert_opened_from(
    db: &DatabaseConnection,
    opened_from: UserSessionId,
    session: ActiveModel,
) -> Result<(), WarpgateError> {
    let transaction = begin_write(db).await?;
    if lock_for_update(&transaction, opened_from)
        .await?
        .is_none_or(|parent| parent.ended.is_some())
    {
        return Err(WarpgateError::UserSessionEnded);
    }
    Entity::insert(ActiveModel {
        opened_from: ActiveValue::Set(Some(opened_from)),
        ..session
    })
    .exec_without_returning(&transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Ends a user session, the sessions opened from it, and the target sessions
/// of each, in one transaction. The caller logs the result after the commit.
///
/// The session's row is locked first and those opened from it after, in the
/// order every path takes. A session is recorded as opened from another only
/// under that one's lock ([`insert_opened_from`]), so there is no later one to
/// miss. Nothing is opened from a session that was itself opened from one.
///
/// `closed` is recorded for the session ([`Model::closed`]). Those opened from it
/// are closed either way.
pub async fn mark_ended_in_transaction(
    transaction: &DatabaseTransaction,
    id: UserSessionId,
    closed: bool,
) -> Result<EndedTargetSessions, WarpgateError> {
    let Some(session) = lock_for_update(transaction, id).await? else {
        return Ok(EndedTargetSessions::none(id));
    };
    if session.ended.is_some() {
        return Ok(EndedTargetSessions::none(id));
    }
    let mut ended = end_locked(transaction, session, closed).await?;

    // A locking read: the caller may have read something before it got the lock,
    // and on MySQL a plain read would then show the rows as they were at that
    // time, without a session opened since.
    let opened = Entity::find()
        .filter(Column::OpenedFrom.eq(id))
        .filter(Column::Ended.is_null())
        .lock_exclusive()
        .all(transaction)
        .await?;
    for session in opened {
        ended.opened.push(end_locked(transaction, session, true).await?);
    }
    Ok(ended)
}

/// Ends the open session `session`, whose row is locked, and its target sessions
async fn end_locked(
    transaction: &DatabaseTransaction,
    session: Model,
    closed: bool,
) -> Result<EndedTargetSessions, WarpgateError> {
    let id = session.id;
    Entity::update_many()
        .col_expr(Column::Ended, Expr::value(OffsetDateTime::now_utc()))
        .col_expr(Column::Closed, Expr::value(closed.then_some(true)))
        .filter(Column::Id.eq(id))
        .filter(Column::Ended.is_null())
        .exec(transaction)
        .await?;

    // Locking for the same reason. The update below takes these locks anyway
    let children = TargetSession::Entity::find()
        .filter(TargetSession::Column::UserSessionId.eq(id))
        .filter(TargetSession::Column::Ended.is_null())
        .lock_exclusive()
        .all(transaction)
        .await?;
    TargetSession::Entity::update_many()
        .col_expr(
            TargetSession::Column::Ended,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(TargetSession::Column::UserSessionId.eq(id))
        .filter(TargetSession::Column::Ended.is_null())
        .exec(transaction)
        .await?;

    Ok(EndedTargetSessions {
        id,
        children,
        user_id: session.user_id,
        username: session.username,
        opened: vec![],
    })
}
