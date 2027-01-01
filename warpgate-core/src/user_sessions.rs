//! Ending user sessions, with the audit events and cleanup that follow

use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::IntoCondition;
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, QuerySelect,
};
use tracing::error;
use uuid::Uuid;
use warpgate_common::{UserId, UserSessionId, WarpgateError};
use warpgate_db_entities::UserSession::{EndedTargetSessions, mark_ended_in_transaction};
use warpgate_db_entities::{
    HttpSession, SessionApprovalRequest, TargetSession, UserSession, begin_write,
};

use crate::logging::AuditEvent;

/// Logs the ended target sessions and closes the approval requests, of the
/// session and of those that ended with it. Call it only after the transaction
/// that ended them has committed
pub async fn settle(mut ended: EndedTargetSessions, db: &DatabaseConnection) {
    let opened = std::mem::take(&mut ended.opened);
    settle_one(&ended, db).await;
    for session in &opened {
        settle_one(session, db).await;
    }
}

async fn settle_one(ended: &EndedTargetSessions, db: &DatabaseConnection) {
    let id = ended.id;
    if let (Some(user_id), Some(username)) = (ended.user_id, &ended.username) {
        for child in &ended.children {
            emit_ended_audit_event(child, user_id, username);
        }
    }
    if let Err(error) = SessionApprovalRequest::abandon_requests_for_session(db, id).await {
        error!(%error, %id, "Could not close the session's approval requests");
    }
}

fn emit_ended_audit_event(session: &TargetSession::Model, user_id: UserId, username: &str) {
    let Some(target_name) = serde_json::from_str::<serde_json::Value>(&session.target_snapshot)
        .ok()
        .and_then(|value| {
            value
                .get("name")
                .and_then(|name| name.as_str())
                .map(str::to_owned)
        })
    else {
        return;
    };
    AuditEvent::TargetSessionEnded {
        session_id: session.id.0,
        target_id: session.target_id,
        target_name,
        user_id,
        username: username.into(),
    }
    .emit();
}

/// Whether none of the sessions `ids`, each named once, has ended, by their
/// rows, which are ended before anyone is told of the close.
pub async fn all_open(
    db: &DatabaseConnection,
    ids: &[UserSessionId],
) -> Result<bool, WarpgateError> {
    if ids.is_empty() {
        return Ok(true);
    }
    let open = UserSession::Entity::find()
        .filter(UserSession::Column::Id.is_in(ids.iter().copied()))
        .filter(UserSession::Column::Ended.is_null())
        .count(db)
        .await?;
    Ok(open == ids.len() as u64)
}

/// Whether the session `id` was closed, and did not end by itself
/// ([`UserSession::Model::closed`]).
pub async fn is_closed(db: &DatabaseConnection, id: UserSessionId) -> Result<bool, WarpgateError> {
    let closed = UserSession::Entity::find_by_id(id)
        .filter(UserSession::Column::Closed.eq(true))
        .count(db)
        .await?;
    Ok(closed > 0)
}

/// Ends a session that is over by itself, or that its own page is done with.
pub async fn mark_ended_including_target_sessions(
    db: &DatabaseConnection,
    id: UserSessionId,
) -> Result<(), WarpgateError> {
    let transaction = begin_write(db).await?;
    let ended = mark_ended_in_transaction(&transaction, id, false).await?;
    transaction.commit().await?;
    settle(ended, db).await;
    Ok(())
}

/// The definite way to close a session
pub async fn revoke(db: &DatabaseConnection, id: UserSessionId) -> Result<(), WarpgateError> {
    revoke_keeping(db, id, None).await
}

/// [`revoke`], except that the stored browser session `keep` (by its id),
/// which the calling request goes on to write, is emptied rather than deleted:
/// the row stays for that write. It must not keep its contents, because a
/// request answered with an error writes nothing back, and the cookie would
/// then stay signed in to a login that has ended. Every other browser session
/// of the login is deleted.
pub async fn revoke_keeping(
    db: &DatabaseConnection,
    id: UserSessionId,
    keep: Option<&str>,
) -> Result<(), WarpgateError> {
    let transaction = begin_write(db).await?;
    let ended = mark_ended_in_transaction(&transaction, id, true).await?;
    let mut others =
        HttpSession::Entity::delete_many().filter(HttpSession::Column::UserSessionId.eq(id));
    if let Some(keep) = keep {
        others = others.filter(HttpSession::Column::Id.ne(keep));
        HttpSession::Entity::update_many()
            .set(HttpSession::ActiveModel {
                data: Set("{}".to_owned()),
                user_session_id: Set(None),
                sso_provider: Set(None),
                sso_subject: Set(None),
                sso_sid: Set(None),
                signed_in_at: Set(None),
                ..Default::default()
            })
            .filter(HttpSession::Column::Id.eq(keep))
            .filter(HttpSession::Column::UserSessionId.eq(id))
            .exec(&transaction)
            .await?;
    }
    others.exec(&transaction).await?;
    transaction.commit().await?;
    settle(ended, db).await;
    Ok(())
}

/// Returns the ids it ended.
pub async fn revoke_open_matching(
    db: &DatabaseConnection,
    filter: impl IntoCondition,
) -> Result<Vec<UserSessionId>, WarpgateError> {
    let open: Vec<Uuid> = UserSession::Entity::find()
        .filter(UserSession::Column::Ended.is_null())
        .filter(filter)
        .select_only()
        .column(UserSession::Column::Id)
        .into_tuple()
        .all(db)
        .await?;
    let open: Vec<UserSessionId> = open.into_iter().map(UserSessionId).collect();
    for id in &open {
        // one at a time to emit audit events
        revoke(db, *id).await?;
    }
    Ok(open)
}
