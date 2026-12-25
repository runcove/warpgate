use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::IntoCondition;
use sea_orm::{Database, DatabaseConnection, EntityTrait, QueryFilter};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::auth::{
    ApprovalKind, ApprovalScope, AuthStateUserInfo, RememberApprovalBy, StoredCredential,
    StoredCredentialFingerprint, StoredCredentialKind, WebApprovalMatchKey,
};
use warpgate_common::{NodeId, Protocol, UserSessionId};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::SessionApprovalRequest::{
    self, Advertised, ApprovalActor, close_request, mark_consumed, upsert_request,
};
use warpgate_db_migrations::migrate_database;

use super::*;

async fn migrated_db() -> DatabaseConnection {
    set_config_migration_values(ConfigMigrationValues::default());
    let db = Database::connect("sqlite::memory:").await.unwrap();
    migrate_database(&db).await.unwrap();
    db
}

async fn advertise_row(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    subject: &ApprovalSubject,
) {
    advertise_row_on(db, NodeId(Uuid::new_v4()), session_id, subject).await;
}

/// [`advertise_row`], on a named node — for tests of delivery, which is
/// node-scoped: a row is only delivered (or declared undeliverable) by the
/// node it names.
async fn advertise_row_on(
    db: &DatabaseConnection,
    node_id: NodeId,
    session_id: UserSessionId,
    subject: &ApprovalSubject,
) {
    // The administrator half goes through the real advertiser, so the reuse
    // policy under test is the one production passes.
    if matches!(subject.kind, ApprovalKind::Admin) {
        let mut subject = subject.clone();
        subject.session_id = session_id;
        super::wait::advertise_admin_request(db, node_id, &subject)
            .await
            .unwrap();
        return;
    }
    // Only the user half reaches here, and a user question carries a code and
    // no ticket — which is now the only shape one can be built in.
    upsert_request(
        db,
        SessionApprovalRequest::NewRequest {
            session_id,
            target: subject.target_name.clone(),
            node_id,
            protocol: subject.protocol.to_string(),
            username: subject.user_info.username.clone(),
            user_id: subject.user_info.id,
            remote_address: subject.remote_ip.map(|ip| ip.to_string()),
            match_digest: subject.match_digest(),
            started: OffsetDateTime::now_utc(),
            about: SessionApprovalRequest::RequestAsk::User {
                identification_string: "TEST".to_owned(),
            },
        },
    )
    .await
    .unwrap();
}

fn plain_subject(target: &str) -> ApprovalSubject {
    ApprovalSubject {
        kind: ApprovalKind::Admin,
        session_id: UserSessionId(Uuid::new_v4()),
        user_info: AuthStateUserInfo {
            id: Uuid::new_v4(),
            username: "someone".into(),
        },
        protocol: Protocol::Ssh,
        target_name: target.into(),
        remote_ip: None,
        remember_by: RememberApprovalBy::Nothing,
        ticket_id: None,
    }
}

async fn pending_row(db: &DatabaseConnection, session_id: UserSessionId, target: &str) {
    advertise_row(db, session_id, &plain_subject(target)).await;
}

fn admin_actor() -> ApprovalActor {
    ApprovalActor {
        username: Some("admin".into()),
        user_id: Uuid::nil(),
        sso_at: None,
    }
}

async fn find_question(
    db: &DatabaseConnection,
    which: SessionApprovalRequest::Key,
) -> Result<Option<SessionApprovalRequest::Model>, WarpgateError> {
    Ok(SessionApprovalRequest::Entity::find()
        .filter(which.into_condition())
        .one(db)
        .await?)
}

async fn approve(db: &DatabaseConnection, session_id: UserSessionId, target: &str) -> bool {
    approve_with_scope(db, session_id, target, ApprovalScope::Once).await
}

async fn approve_with_scope(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target: &str,
    scope: ApprovalScope,
) -> bool {
    record_decision(
        db,
        session_id,
        ApprovalKind::Admin,
        target,
        ApprovalDecision::Approved(scope),
        admin_actor(),
    )
    .await
    .unwrap()
}

async fn status_of(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target: &str,
) -> SessionApprovalRequest::ApprovalRequestStatus {
    let which = SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, target);

    SessionApprovalRequest::Entity::find()
        .filter(which.into_condition())
        .one(db)
        .await
        .unwrap()
        .expect("the request should still exist")
        .status
}

/// Every request of one kind on a session, across its targets.
fn one_request(session_id: UserSessionId, kind: ApprovalKind) -> Condition {
    SessionApprovalRequest::Column::SessionId
        .eq(session_id)
        .and(SessionApprovalRequest::Column::Kind.eq(kind))
        .into_condition()
}

/// Moves a request's start time into the past, so the reaper sees it as
/// older than the window anything could still be waiting for.
async fn backdate_request(db: &DatabaseConnection, session_id: UserSessionId, by: Duration) {
    SessionApprovalRequest::Entity::update_many()
        .col_expr(
            SessionApprovalRequest::Column::Started,
            (OffsetDateTime::now_utc() - time::Duration::seconds(by.as_secs() as i64)).into(),
        )
        .filter(one_request(session_id, ApprovalKind::Admin))
        .exec(db)
        .await
        .unwrap();
}

/// The request of one kind on a session, where only one can exist: a login has
/// a single target name fixed when its auth state is built, so its own approval
/// is unambiguous. Administrator gates name their target — see
/// [`find_question`].
async fn find_request(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    kind: ApprovalKind,
) -> Result<Option<SessionApprovalRequest::Model>, WarpgateError> {
    Ok(SessionApprovalRequest::Entity::find()
        .filter(one_request(session_id, kind))
        .one(db)
        .await?)
}

/// A revoked session (admin close, logout, cookie expiry) can no longer be admitted, so its
/// pending questions must leave the inbox at once rather than wait for the reaper.
#[tokio::test]
async fn revoking_a_session_abandons_its_pending_requests() {
    use SessionApprovalRequest::ApprovalRequestStatus as Status;

    let db = migrated_db().await;
    let revoked = UserSessionId(Uuid::new_v4());
    let other = UserSessionId(Uuid::new_v4());
    pending_row(&db, revoked, "a-target").await;
    pending_row(&db, other, "a-target").await;

    warpgate_db_entities::UserSession::revoke(&db, revoked)
        .await
        .unwrap();

    assert_eq!(status_of(&db, revoked, "a-target").await, Status::Abandoned);
    assert_eq!(status_of(&db, other, "a-target").await, Status::Pending);
}

/// Nothing else ends a request whose owning node died mid-hold: the guard's
/// `Drop` never ran, and no waiter is left to time out. Without the reaper
/// the row sits in the inbox forever, offering an administrator a session
/// that no longer exists.
#[tokio::test]
async fn reaping_ends_requests_nobody_can_still_be_waiting_on() {
    use SessionApprovalRequest::ApprovalRequestStatus as Status;

    let db = migrated_db().await;
    let stale = UserSessionId(Uuid::new_v4());
    let recent = UserSessionId(Uuid::new_v4());
    pending_row(&db, stale, "a-target").await;
    pending_row(&db, recent, "a-target").await;
    // Past any window: the lifetime is the approval timeout, never shorter
    // than the auth-state timeout.
    backdate_request(&db, stale, Duration::from_secs(24 * 3600)).await;

    reap_stale(&db).await.unwrap();

    assert_eq!(status_of(&db, stale, "a-target").await, Status::Abandoned);
    assert_eq!(
        status_of(&db, recent, "a-target").await,
        Status::Pending,
        "a request still inside its window is still a live question",
    );
}

/// Audit retention is configured independently of the approval window, so a
/// short retention meets rows that are still live. Deleting one a held
/// connection is polling reads to that connection as "no longer a live
/// question" — it would deny a session no administrator decided against, and
/// erase the record of the request in the same stroke.
#[tokio::test]
async fn pruning_leaves_anything_still_being_waited_on() {
    let db = migrated_db().await;
    let asking = UserSessionId(Uuid::new_v4());
    let answered = UserSessionId(Uuid::new_v4());
    let delivered = UserSessionId(Uuid::new_v4());
    let gave_up = UserSessionId(Uuid::new_v4());

    for session in [asking, answered, delivered, gave_up] {
        pending_row(&db, session, "a-target").await;
    }
    // Answered, but the owning node has yet to read it back.
    assert!(approve(&db, answered, "a-target").await);
    // Answered and picked up.
    assert!(approve(&db, delivered, "a-target").await);
    mark_consumed(
        &db,
        SessionApprovalRequest::Key::new(delivered, ApprovalKind::Admin, "a-target"),
    )
    .await
    .unwrap();
    // Ended without an answer.
    close_request(
        &db,
        gave_up,
        ApprovalKind::Admin,
        "a-target",
        SessionApprovalRequest::UndecidedApprovalRequestStatus::Abandoned,
    )
    .await
    .unwrap();

    // Every row is older than the retention.
    SessionApprovalRequest::delete_all_before(&db, OffsetDateTime::now_utc())
        .await
        .unwrap();

    let survives = async |session| {
        find_question(
            &db,
            SessionApprovalRequest::Key::new(session, ApprovalKind::Admin, "a-target"),
        )
        .await
        .unwrap()
        .is_some()
    };
    assert!(survives(asking).await, "a question still being asked");
    assert!(
        survives(answered).await,
        "an answer the owning node has yet to read back",
    );
    assert!(
        !survives(delivered).await,
        "a delivered decision is history"
    );
    assert!(!survives(gave_up).await, "an abandoned request is history");
}

/// The sweep selects a batch and then deletes it in a second statement. A
/// request that stops matching in between must survive: one reopened (and
/// reopening spends a ticket use, which a delete would not refund) is live
/// again, and one whose start moved past the cutoff is no longer expired.
#[tokio::test]
async fn batch_delete_spares_a_row_that_stopped_matching_after_the_select() {
    use sea_orm::sea_query::Expr;

    let db = migrated_db().await;
    let reopened = UserSessionId(Uuid::new_v4());
    let restarted = UserSessionId(Uuid::new_v4());
    let expired = [UserSessionId(Uuid::new_v4()), UserSessionId(Uuid::new_v4())];
    let all = [reopened, restarted, expired[0], expired[1]];
    for session in all {
        pending_row(&db, session, "a-target").await;
        close_request(
            &db,
            session,
            ApprovalKind::Admin,
            "a-target",
            SessionApprovalRequest::UndecidedApprovalRequestStatus::Abandoned,
        )
        .await
        .unwrap();
    }

    // Every row is inactive and older than the cutoff: the select takes all four.
    let cutoff = OffsetDateTime::now_utc() + time::Duration::hours(1);
    let batch = SessionApprovalRequest::Entity::find()
        .all(&db)
        .await
        .unwrap();
    assert_eq!(batch.len(), all.len());

    // Between the select and the delete: one request is reopened through the
    // real path, and another's start moves past the cutoff.
    pending_row(&db, reopened, "a-target").await;
    assert_eq!(
        status_of(&db, reopened, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Pending,
        "the setup must have reopened the request",
    );
    SessionApprovalRequest::Entity::update_many()
        .col_expr(
            SessionApprovalRequest::Column::Started,
            Expr::value(cutoff + time::Duration::hours(1)),
        )
        .filter(one_request(restarted, ApprovalKind::Admin))
        .exec(&db)
        .await
        .unwrap();

    let deleted = SessionApprovalRequest::delete_selected_before(&db, &batch, cutoff)
        .await
        .unwrap();

    assert_eq!(deleted, 2);
    let survives = async |session| {
        find_question(
            &db,
            SessionApprovalRequest::Key::new(session, ApprovalKind::Admin, "a-target"),
        )
        .await
        .unwrap()
        .is_some()
    };
    assert!(
        survives(reopened).await,
        "a request reopened since the select"
    );
    assert!(
        survives(restarted).await,
        "a request no longer before the cutoff"
    );
    for session in expired {
        assert!(!survives(session).await, "an expired request is deleted");
    }
}

/// The reaper runs on a timer against every row in the table, so it meets
/// answered ones too. An answer outranks the reaper: the owning node may
/// not have picked it up yet, and overwriting it would deny a session an
/// administrator approved.
#[tokio::test]
async fn reaping_never_erases_an_answer() {
    use SessionApprovalRequest::ApprovalRequestStatus as Status;

    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    pending_row(&db, session_id, "a-target").await;
    assert!(approve(&db, session_id, "a-target").await);
    backdate_request(&db, session_id, Duration::from_secs(24 * 3600)).await;

    reap_stale(&db).await.unwrap();

    assert_eq!(
        status_of(&db, session_id, "a-target").await,
        Status::Approved
    );
}

/// A request/response protocol re-enters its gate on every request, so the
/// same session re-advertises constantly. If that overwrote the decision
/// columns it would erase an administrator's answer, and the session would
/// wait forever while the inbox kept offering it again.
#[tokio::test]
async fn re_advertising_keeps_a_recorded_decision() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    pending_row(&db, session_id, "a-target").await;
    assert!(approve(&db, session_id, "a-target").await);

    pending_row(&db, session_id, "a-target").await;

    let row = find_request(&db, session_id, ApprovalKind::Admin)
        .await
        .unwrap()
        .expect("the request should still exist");
    assert!(
        matches!(row_state(&row).unwrap(), RowState::Decided(..)),
        "re-advertising must not erase the recorded decision",
    );
}

/// The identity columns are what an approver decided about — and what the
/// grace-period bypass later matches a connection against. Re-advertising
/// while an answer stands must therefore leave them exactly as they were:
/// rewriting them would re-key a standing grant to credentials and an
/// address nobody approved, and corrupt the record of what was asked.
#[tokio::test]
async fn re_advertising_does_not_rewrite_what_was_approved() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());

    let mut asked = plain_subject("a-target");
    asked.session_id = session_id;
    asked.remote_ip = Some("10.0.0.1".parse().unwrap());
    advertise_row(&db, session_id, &asked).await;
    assert!(approve(&db, session_id, "a-target").await);

    let approved = find_question(
        &db,
        SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "a-target"),
    )
    .await
    .unwrap()
    .expect("the request should still exist");

    // The same question asked again, by a connection presenting different
    // credentials from a different address, before the owner picks the
    // answer up.
    let mut asked_again = asked.clone();
    asked_again.remote_ip = Some("10.0.0.2".parse().unwrap());
    asked_again.remember_by = password_credentials([7; 32]);
    advertise_row(&db, session_id, &asked_again).await;

    let after = find_question(
        &db,
        SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "a-target"),
    )
    .await
    .unwrap()
    .expect("the request should still exist");
    assert_eq!(
        after.remote_address, approved.remote_address,
        "an answered request must keep the address it was approved for",
    );
    assert_eq!(
        after.match_digest, approved.match_digest,
        "an answered request must keep the credentials it was approved for",
    );
    assert_eq!(after.node_id, approved.node_id);
    assert_eq!(after.started, approved.started);
}

/// Rows outlive their gate now, so a session that gates again — a new
/// target, or a retry after a timeout — would otherwise read the previous
/// gate's answer as this one's and walk straight through.
#[tokio::test]
async fn re_advertising_reopens_a_finished_request() {
    let db = migrated_db().await;

    for finished in [
        SessionApprovalRequest::UndecidedApprovalRequestStatus::TimedOut,
        SessionApprovalRequest::UndecidedApprovalRequestStatus::Abandoned,
    ] {
        let session_id = UserSessionId(Uuid::new_v4());
        pending_row(&db, session_id, "a-target").await;
        close_request(&db, session_id, ApprovalKind::Admin, "a-target", finished)
            .await
            .unwrap();

        pending_row(&db, session_id, "a-target").await;

        let row = find_question(
            &db,
            SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "a-target"),
        )
        .await
        .unwrap()
        .expect("the request should still exist");
        assert_eq!(
            row.status,
            SessionApprovalRequest::ApprovalRequestStatus::Pending,
            "a request left {finished:?} must be reopened, not reused",
        );
        // Closing stamps `resolved_at`, so a reopening that left it behind
        // would read as a question that had already been answered.
        assert!(
            row.resolved_at.is_none(),
            "reopening must leave nothing of how the previous asking ended",
        );
        assert!(row.consumed_at.is_none());
        assert!(row.scope.is_none());
        assert!(row.resolved_by_username.is_none());
    }
}

/// A delivered decision stands, whatever asks next. No protocol can put a second
/// question under one key anyway — `(user_session_id, target_id)` is unique and
/// a target session only ends with its parent, so an admitted session keeps its
/// access row and never reaches the gate again; and every protocol that can be
/// self-approved takes a fresh session id per attempt. Were one to, the answer
/// already on the row is the right one: rewriting it would put a settled
/// question to an approver again and destroy the record of the first answer.
#[tokio::test]
async fn re_advertising_reuses_a_consumed_decision() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    pending_row(&db, session_id, "a-target").await;
    assert!(approve_with_scope(&db, session_id, "a-target", ApprovalScope::Target).await);
    mark_consumed(
        &db,
        SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "a-target".into()),
    )
    .await
    .unwrap();

    pending_row(&db, session_id, "a-target").await;

    let row = find_request(&db, session_id, ApprovalKind::Admin)
        .await
        .unwrap()
        .expect("the request should still exist");
    assert_eq!(
        row.status,
        SessionApprovalRequest::ApprovalRequestStatus::Approved,
        "the decision must stand, to be reused rather than re-asked",
    );
    assert_eq!(row.scope, Some(ApprovalScope::Target));
    assert_eq!(row.resolved_by_username.as_deref(), Some("admin"));
    assert!(
        row.consumed_at.is_some(),
        "and the record of it having been delivered",
    );
}

/// A decision names the question it answers. A request reopened for a
/// different target between the approver's screen and their click is a
/// question they were never shown, and their answer must not land on it.
#[tokio::test]
async fn a_decision_names_its_question() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    pending_row(&db, session_id, "a-target").await;

    assert!(
        !approve(&db, session_id, "another-target").await,
        "a decision about a different target must not be recorded",
    );
    assert_eq!(
        status_of(&db, session_id, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Pending,
    );
}

/// Gating for a second target asks a second question. It gets its own row,
/// and the answer already given about the first stays exactly as the
/// administrator left it — the record of who approved what is the table,
/// and a session reaching two targets must not cost it one of them.
#[tokio::test]
async fn a_second_target_asks_alongside_the_first() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    pending_row(&db, session_id, "a-target").await;
    assert!(approve_with_scope(&db, session_id, "a-target", ApprovalScope::Target).await);

    pending_row(&db, session_id, "b-target").await;

    let first = find_question(
        &db,
        SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "a-target"),
    )
    .await
    .unwrap()
    .expect("the answered question must still be on record");
    assert_eq!(
        first.status,
        SessionApprovalRequest::ApprovalRequestStatus::Approved,
    );
    assert_eq!(
        first.scope,
        Some(ApprovalScope::Target),
        "the grant the administrator gave must survive the next question",
    );
    assert_eq!(first.resolved_by_username.as_deref(), Some("admin"));

    let second = find_question(
        &db,
        SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "b-target"),
    )
    .await
    .unwrap()
    .expect("the new question should exist");
    assert_eq!(
        second.status,
        SessionApprovalRequest::ApprovalRequestStatus::Pending,
    );
    assert!(second.scope.is_none());
    assert!(second.resolved_by_username.is_none());
}

/// A session's questions are answered one at a time and in any order, so a
/// waiter must read only its own row: admitting a connection on the
/// strength of an approval given for a different target would let one
/// decision open two doors.
#[tokio::test]
async fn a_waiter_only_sees_answers_to_its_own_question() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    pending_row(&db, session_id, "a-target").await;
    pending_row(&db, session_id, "b-target").await;
    assert!(approve(&db, session_id, "b-target").await);

    let outcome = await_row_decision(
        &db,
        session_id,
        ApprovalKind::Admin,
        "a-target",
        Duration::from_millis(1500),
    )
    .await
    .unwrap();
    assert!(
        matches!(outcome, DecisionWaitOutcome::TimedOut),
        "a wait must not adopt an answer given about another target",
    );
}

/// Closing is what replaces deleting: a waiter that gives up must leave the
/// row behind as the record, must not overwrite an answer that landed
/// while it was giving up, and must not touch the session's other
/// questions.
#[tokio::test]
async fn closing_keeps_the_row_and_never_overwrites_an_answer() {
    let db = migrated_db().await;

    let abandoned = UserSessionId(Uuid::new_v4());
    pending_row(&db, abandoned, "a-target").await;
    SessionApprovalRequest::abandon_requests_for_session(&db, abandoned)
        .await
        .unwrap();
    assert_eq!(
        status_of(&db, abandoned, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Abandoned,
    );

    let answered = UserSessionId(Uuid::new_v4());
    pending_row(&db, answered, "a-target").await;
    assert!(approve(&db, answered, "a-target").await);
    close_request(
        &db,
        answered,
        ApprovalKind::Admin,
        "a-target",
        SessionApprovalRequest::UndecidedApprovalRequestStatus::TimedOut,
    )
    .await
    .unwrap();
    assert_eq!(
        status_of(&db, answered, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Approved,
    );

    let two_targets = UserSessionId(Uuid::new_v4());
    pending_row(&db, two_targets, "a-target").await;
    pending_row(&db, two_targets, "b-target").await;
    close_request(
        &db,
        two_targets,
        ApprovalKind::Admin,
        "a-target",
        SessionApprovalRequest::UndecidedApprovalRequestStatus::TimedOut,
    )
    .await
    .unwrap();
    assert_eq!(
        status_of(&db, two_targets, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::TimedOut,
    );
    assert_eq!(
        status_of(&db, two_targets, "b-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Pending,
        "closing one question must not end the session's others",
    );
}

/// A timeout close that loses the race to a decision must leave the decision
/// in place and let the gate read it; one that wins is the only one audited.
#[tokio::test]
async fn a_decision_that_beats_the_timeout_close_is_honoured() {
    let db = migrated_db().await;

    let unanswered = plain_subject("a-target");
    pending_row(&db, unanswered.session_id, "a-target").await;
    assert!(
        super::wait::close_timed_out(&db, &unanswered)
            .await
            .unwrap()
    );
    assert_eq!(
        status_of(&db, unanswered.session_id, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::TimedOut,
    );
    assert!(
        super::wait::row_decision(&db, unanswered.session_id, ApprovalKind::Admin, "a-target")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !super::wait::close_timed_out(&db, &unanswered)
            .await
            .unwrap(),
        "a second close finds nothing left to end",
    );

    let answered = plain_subject("a-target");
    pending_row(&db, answered.session_id, "a-target").await;
    assert!(approve(&db, answered.session_id, "a-target").await);
    assert!(!super::wait::close_timed_out(&db, &answered).await.unwrap());
    assert!(matches!(
        super::wait::row_decision(&db, answered.session_id, ApprovalKind::Admin, "a-target")
            .await
            .unwrap(),
        Some(ApprovalDecision::Approved(ApprovalScope::Once)),
    ));
}

/// The waiting side has to notice a decision written by *another* task —
/// that hand-off is the whole substrate, and a wait that only ever reads the
/// row once would hold the session open forever.
#[tokio::test]
async fn a_decision_written_later_is_picked_up() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    pending_row(&db, session_id, "a-target").await;

    let writer = {
        let db = db.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            record_decision(
                &db,
                session_id,
                ApprovalKind::Admin,
                "a-target",
                ApprovalDecision::Approved(ApprovalScope::Once),
                ApprovalActor {
                    username: Some("admin".into()),
                    user_id: Uuid::nil(),
                    sso_at: None,
                },
            )
            .await
            .unwrap()
        })
    };

    let outcome = await_row_decision(
        &db,
        session_id,
        ApprovalKind::Admin,
        "a-target",
        Duration::from_secs(20),
    )
    .await
    .unwrap();

    assert!(
        writer.await.unwrap(),
        "the decision should have been recorded"
    );
    assert!(
        matches!(
            outcome,
            DecisionWaitOutcome::Decided(ApprovalDecision::Approved(ApprovalScope::Once))
        ),
        "the wait should have seen the recorded decision",
    );
}

fn password_credentials(hash: [u8; 32]) -> RememberApprovalBy {
    RememberApprovalBy::from_credentials(vec![StoredCredential::new(
        StoredCredentialKind::Password,
        Uuid::from_u128(u128::from(hash[0])),
        StoredCredentialFingerprint::of_stored_verifier(hash.as_slice()),
    )])
}

fn remembered_subject(target: &str, hash: [u8; 32]) -> ApprovalSubject {
    ApprovalSubject {
        remote_ip: Some("10.0.0.5".parse().unwrap()),
        remember_by: password_credentials(hash),
        ..plain_subject(target)
    }
}

fn lookup_key(target: &str, hash: [u8; 32]) -> WebApprovalMatchKey {
    WebApprovalMatchKey::build(
        ApprovalKind::Admin,
        "10.0.0.5".parse().unwrap(),
        Protocol::Ssh,
        // Case differs from the stored row's "someone" on purpose:
        // usernames compare case-insensitively across the auth stack.
        "Someone",
        target,
        &password_credentials(hash),
    )
    .expect("a subject with an origin and credentials is keyable")
}

async fn remembered_approval(
    db: &DatabaseConnection,
    target: &str,
    hash: [u8; 32],
    scope: ApprovalScope,
) -> UserSessionId {
    let session_id = UserSessionId(Uuid::new_v4());
    advertise_row(db, session_id, &remembered_subject(target, hash)).await;
    assert!(approve_with_scope(db, session_id, target, scope).await);
    session_id
}

const GRACE: Duration = Duration::from_secs(3600);

/// A login whose only factor was the approval itself has no stored
/// credentials, and is remembered on the empty set — a bucket of its own,
/// never matched by a login that presented a credential.
#[tokio::test]
async fn an_approval_only_login_is_remembered_on_the_empty_credential_set() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    let subject = ApprovalSubject {
        remote_ip: Some("10.0.0.5".parse().unwrap()),
        remember_by: RememberApprovalBy::from_credentials(vec![]),
        ..plain_subject("prod")
    };
    advertise_row(&db, session_id, &subject).await;
    assert!(approve_with_scope(&db, session_id, "prod", ApprovalScope::AllTargets).await);

    let empty_key = |target: &str| {
        WebApprovalMatchKey::build(
            ApprovalKind::Admin,
            "10.0.0.5".parse().unwrap(),
            Protocol::Ssh,
            "someone",
            target,
            &RememberApprovalBy::from_credentials(vec![]),
        )
        .unwrap()
    };
    assert!(
        approval_is_remembered(&db, &empty_key("prod"), GRACE)
            .await
            .unwrap()
    );
    assert!(
        approval_is_remembered(&db, &empty_key("staging"), GRACE)
            .await
            .unwrap()
    );
    assert!(
        !approval_is_remembered(&db, &lookup_key("prod", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
}

/// The bypass answers from the stored rows, so it must demand the full
/// match: the kind, the target, the credentials, and a fresh resolution.
#[tokio::test]
async fn a_remembered_approval_requires_a_full_match() {
    let db = migrated_db().await;
    remembered_approval(&db, "prod", [7u8; 32], ApprovalScope::Target).await;

    assert!(
        approval_is_remembered(&db, &lookup_key("prod", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
    // Another target is not covered.
    assert!(
        !approval_is_remembered(&db, &lookup_key("staging", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
    // Different credentials are not covered.
    assert!(
        !approval_is_remembered(&db, &lookup_key("prod", [9u8; 32]), GRACE)
            .await
            .unwrap()
    );
    // A zero grace is never fresh, so approval is required again.
    assert!(
        !approval_is_remembered(&db, &lookup_key("prod", [7u8; 32]), Duration::ZERO,)
            .await
            .unwrap()
    );

    // The other approval kind is a different question entirely.
    let existing = lookup_key("prod", [7u8; 32]);

    let other_kind = WebApprovalMatchKey::build(
        ApprovalKind::User,
        existing.identity().remote_ip(),
        existing.identity().protocol(),
        existing.identity().username(),
        "prod",
        &RememberApprovalBy::Credentials(existing.identity().other_credentials().clone()),
    )
    .unwrap();

    assert!(
        !approval_is_remembered(&db, &other_kind, GRACE)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn an_all_targets_grant_covers_every_target() {
    let db = migrated_db().await;
    remembered_approval(&db, "prod", [7u8; 32], ApprovalScope::AllTargets).await;

    assert!(
        approval_is_remembered(&db, &lookup_key("prod", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
    assert!(
        approval_is_remembered(&db, &lookup_key("staging", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
    // Approving every target is strictly broader than approving a portal
    // sign-in, so it subsumes an untargeted ask too.
    assert!(
        approval_is_remembered(&db, &lookup_key("", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
}

/// An HTTP sign-in / SSH menu login carries no target. A grant given to
/// one must not stand in for approval of an actual target, nor a target's
/// grant for it.
#[tokio::test]
async fn an_untargeted_grant_is_its_own_bucket() {
    let db = migrated_db().await;
    remembered_approval(&db, "", [7u8; 32], ApprovalScope::Target).await;

    assert!(
        approval_is_remembered(&db, &lookup_key("", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
    assert!(
        !approval_is_remembered(&db, &lookup_key("prod", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_once_approval_is_not_remembered() {
    let db = migrated_db().await;
    remembered_approval(&db, "prod", [7u8; 32], ApprovalScope::Once).await;

    assert!(
        !approval_is_remembered(&db, &lookup_key("prod", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
}

/// Only an approval grants; a question still open, or one answered with a
/// refusal, remembers nothing.
#[tokio::test]
async fn only_an_approval_is_remembered() {
    let db = migrated_db().await;

    let pending = UserSessionId(Uuid::new_v4());
    advertise_row(&db, pending, &remembered_subject("prod", [7u8; 32])).await;
    assert!(
        !approval_is_remembered(&db, &lookup_key("prod", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );

    assert!(
        record_decision(
            &db,
            pending,
            ApprovalKind::Admin,
            "prod",
            ApprovalDecision::Rejected,
            admin_actor(),
        )
        .await
        .unwrap()
    );
    assert!(
        !approval_is_remembered(&db, &lookup_key("prod", [7u8; 32]), GRACE)
            .await
            .unwrap()
    );
}

async fn ticket_with_uses(db: &DatabaseConnection, uses: i16) -> Uuid {
    seed_ticket(db, Some(uses), None).await
}

/// A ticket row with the user and target rows its foreign keys need
pub(crate) async fn seed_ticket(
    db: &DatabaseConnection,
    uses_left: Option<i16>,
    expiry: Option<OffsetDateTime>,
) -> Uuid {
    use warpgate_db_entities::Target::TargetKind;
    use warpgate_db_entities::{Target, Ticket, User};

    let user_id = Uuid::new_v4();
    User::Entity::insert(User::ActiveModel {
        id: Set(user_id),
        username: Set(format!("user-{user_id}")),
        credential_policy: Set(serde_json::Value::Null),
        description: Set(String::new()),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        creator_user_id: Set(None),
        allowed_ip_ranges: Set(serde_json::Value::Null),
    })
    .exec(db)
    .await
    .unwrap();

    let target_id = Uuid::new_v4();
    Target::Entity::insert(Target::ActiveModel {
        id: Set(target_id),
        name: Set(format!("target-{target_id}")),
        description: Set(String::new()),
        kind: Set(TargetKind::Ssh),
        options: Set(serde_json::Value::Null),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        ticket_max_uses: Set(None),
        require_approval: Set(true),
        creator_user_id: Set(None),
    })
    .exec(db)
    .await
    .unwrap();

    let id = Uuid::new_v4();
    Ticket::Entity::insert(Ticket::ActiveModel {
        id: Set(id),
        secret_hash: Set("hash".into()),
        user_id: Set(user_id),
        description: Set(String::new()),
        target_id: Set(target_id),
        uses_left: Set(uses_left),
        origin: Set(Ticket::TicketOrigin::AdminIssued),
        expiry: Set(expiry),
        created: Set(OffsetDateTime::now_utc()),
    })
    .exec(db)
    .await
    .unwrap();
    id
}

async fn uses_left(db: &DatabaseConnection, id: Uuid) -> Option<i16> {
    use warpgate_db_entities::Ticket;

    Ticket::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .expect("the ticket should exist")
        .uses_left
}

/// The use a question holds was spent when the session authenticated; an
/// approval leaves that spend standing — it transfers to the admitted session
/// — and touches the ticket in no other way, however many gates across the
/// cluster watch the row.
#[tokio::test]
async fn an_approval_keeps_the_spend_and_takes_nothing_more() {
    let db = migrated_db().await;
    // The session's own use is already spent — that is what "the question
    // holds a use" means — leaving none over.
    let ticket_id = ticket_with_uses(&db, 0).await;

    let session_id = UserSessionId(Uuid::new_v4());
    let mut subject = plain_subject("a-target");
    subject.ticket_id = Some(ticket_id);
    advertise_row(&db, session_id, &subject).await;

    // A decision about a different target moves nothing and settles nothing.
    assert!(!approve(&db, session_id, "another-target").await);
    assert_eq!(uses_left(&db, ticket_id).await, Some(0));

    assert!(approve(&db, session_id, "a-target").await);
    assert_eq!(uses_left(&db, ticket_id).await, Some(0));

    // A second decision finds the question already answered.
    assert!(!approve(&db, session_id, "a-target").await);
    assert_eq!(uses_left(&db, ticket_id).await, Some(0));
}

/// A question that ends unanswered gives its use back, and asking the same
/// question again takes a use of its own — the refund is not a free pass to
/// re-ask forever on one spend.
#[tokio::test]
async fn asking_again_re_spends_the_use_a_timeout_gave_back() {
    use SessionApprovalRequest::UndecidedApprovalRequestStatus;

    let db = migrated_db().await;
    let ticket_id = ticket_with_uses(&db, 0).await;

    let session_id = UserSessionId(Uuid::new_v4());
    let mut subject = plain_subject("a-target");
    subject.ticket_id = Some(ticket_id);
    advertise_row(&db, session_id, &subject).await;

    assert!(
        SessionApprovalRequest::close_request(
            &db,
            session_id,
            ApprovalKind::Admin,
            "a-target",
            UndecidedApprovalRequestStatus::TimedOut,
        )
        .await
        .unwrap()
    );
    assert_eq!(
        uses_left(&db, ticket_id).await,
        Some(1),
        "a question that ended unanswered gives the use back",
    );

    advertise_row(&db, session_id, &subject).await;
    assert_eq!(
        status_of(&db, session_id, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Pending,
    );
    assert_eq!(
        uses_left(&db, ticket_id).await,
        Some(0),
        "asking again holds a use of its own",
    );
}

/// When the refunded use has since gone elsewhere, the re-ask is refused
/// rather than opened unpaid — and refused typed, so the gate turns the
/// session away instead of parking it on a question nobody opened.
#[tokio::test]
async fn an_exhausted_ticket_cannot_ask_again() {
    use SessionApprovalRequest::{Advertised, UndecidedApprovalRequestStatus};

    let db = migrated_db().await;
    let ticket_id = ticket_with_uses(&db, 0).await;

    let session_id = UserSessionId(Uuid::new_v4());
    let mut subject = plain_subject("a-target");
    subject.ticket_id = Some(ticket_id);
    advertise_row(&db, session_id, &subject).await;

    assert!(
        SessionApprovalRequest::close_request(
            &db,
            session_id,
            ApprovalKind::Admin,
            "a-target",
            UndecidedApprovalRequestStatus::TimedOut,
        )
        .await
        .unwrap()
    );
    // The refunded use goes to someone else before the re-ask.
    warpgate_db_entities::Ticket::spend_use(&db, ticket_id)
        .await
        .unwrap();

    let advertised = super::wait::advertise_admin_request(&db, NodeId(Uuid::new_v4()), &{
        let mut again = subject.clone();
        again.session_id = session_id;
        again
    })
    .await
    .unwrap();
    assert_eq!(advertised, Advertised::TicketExhausted);
    assert_eq!(
        status_of(&db, session_id, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::TimedOut,
        "no question was opened",
    );
    assert_eq!(uses_left(&db, ticket_id).await, Some(0));
}

/// A settle aimed at one asking must not land on its successor: the write is
/// pinned to the asking that was read, and a reopened question is a different
/// asking holding a different use. An unpinned close here would refund a
/// live, paid-for question — and refund again when it later closes.
#[tokio::test]
async fn a_decision_aimed_at_an_earlier_asking_settles_nothing() {
    use SessionApprovalRequest::UndecidedApprovalRequestStatus;

    let db = migrated_db().await;
    let ticket_id = ticket_with_uses(&db, 0).await;

    let session_id = UserSessionId(Uuid::new_v4());
    let mut subject = plain_subject("a-target");
    subject.ticket_id = Some(ticket_id);
    advertise_row(&db, session_id, &subject).await;

    // The first asking, as some slow decision-maker read it.
    let stale = SessionApprovalRequest::Entity::find()
        .filter(
            SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "a-target")
                .into_condition(),
        )
        .one(&db)
        .await
        .unwrap()
        .unwrap();

    // The asking times out (refunding) and is asked afresh (re-spending) —
    // with a renewed `started`, which is what tells the askings apart.
    assert!(
        SessionApprovalRequest::close_request(
            &db,
            session_id,
            ApprovalKind::Admin,
            "a-target",
            UndecidedApprovalRequestStatus::TimedOut,
        )
        .await
        .unwrap()
    );
    advertise_row(&db, session_id, &subject).await;
    assert_eq!(uses_left(&db, ticket_id).await, Some(0));

    let landed = SessionApprovalRequest::settle_request(
        &db,
        &stale,
        SessionApprovalRequest::ApprovalRequestStatus::Rejected,
        None,
        &ApprovalActor {
            username: Some("admin".into()),
            user_id: Uuid::nil(),
            sso_at: None,
        },
    )
    .await
    .unwrap();
    assert!(!landed, "a decision about the earlier asking must not land");
    assert_eq!(
        status_of(&db, session_id, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Pending,
        "the new asking still stands",
    );
    assert_eq!(
        uses_left(&db, ticket_id).await,
        Some(0),
        "and keeps the use it holds",
    );
}

/// A node that dies mid-hold closes nothing itself; the reaper closes for it,
/// and a close gives the use back — so a crash costs the user nothing once
/// the row ages out.
#[tokio::test]
async fn reaping_refunds_what_dead_askings_held() {
    let db = migrated_db().await;
    let ticket_id = ticket_with_uses(&db, 0).await;

    let session_id = UserSessionId(Uuid::new_v4());
    let mut subject = plain_subject("a-target");
    subject.ticket_id = Some(ticket_id);
    advertise_row(&db, session_id, &subject).await;
    backdate_request(&db, session_id, Duration::from_secs(24 * 3600)).await;

    reap_stale(&db).await.unwrap();

    assert_eq!(
        status_of(&db, session_id, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Abandoned,
    );
    assert_eq!(uses_left(&db, ticket_id).await, Some(1));
}

/// Ending a session abandons what it was still asking, one asking at a time,
/// so each gives back the use it held.
#[tokio::test]
async fn session_teardown_gives_held_uses_back() {
    let db = migrated_db().await;
    let ticket_id = ticket_with_uses(&db, 0).await;

    let session_id = UserSessionId(Uuid::new_v4());
    let mut subject = plain_subject("a-target");
    subject.ticket_id = Some(ticket_id);
    advertise_row(&db, session_id, &subject).await;

    SessionApprovalRequest::abandon_requests_for_session(&db, session_id)
        .await
        .unwrap();

    assert_eq!(
        status_of(&db, session_id, "a-target").await,
        SessionApprovalRequest::ApprovalRequestStatus::Abandoned,
    );
    assert_eq!(uses_left(&db, ticket_id).await, Some(1));
}

/// Every audit event this test binary emits, so an assertion can pick out
/// its own by session id. Shared with login_protection's tests:
/// the one global subscriber a test binary can install.
///
/// Installed once and globally rather than per-test with `set_default`:
/// `tracing` caches a callsite first reached with no subscriber listening
/// as never-interested for the whole process, so a thread-local subscriber
/// set afterwards sees nothing whenever another test thread got there
/// first — which passes alone and fails in the suite.
pub(crate) fn audit_events() -> &'static Mutex<Vec<HashMap<&'static str, String>>> {
    crate::recordings::test_support::log_events()
}

/// The audit events of one `_type` recorded for one session.
fn audited_for(session_id: UserSessionId, event_type: &str) -> Vec<HashMap<&'static str, String>> {
    let session = session_id.0.to_string();
    audit_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|values| {
            values.get("session") == Some(&session)
                && values.get("_type").map(String::as_str) == Some(event_type)
        })
        .cloned()
        .collect()
}

/// The administrator acted, so the audit trail must say so regardless of
/// who was listening — a session that gave up, or an owning node that died
/// mid-wait, would otherwise erase an approval from the record entirely.
/// Captured through the same layer the audit sink uses, since an event
/// without a parseable `session` is dropped there and never reaches the
/// session log.
#[tokio::test]
async fn a_decision_is_audited_with_nobody_waiting() {
    let db = migrated_db().await;
    let session_id = UserSessionId(Uuid::new_v4());
    audit_events();
    pending_row(&db, session_id, "a-target").await;

    assert!(approve(&db, session_id, "a-target").await);
    // Answering a question that is already over is not this call's to
    // audit, so a straggling second click must not log a second time.
    assert!(!approve(&db, session_id, "a-target").await);

    let resolved = audited_for(session_id, "SessionApprovalResolved1");

    assert_eq!(
        resolved.len(),
        1,
        "the decision must be audited exactly once, with nobody waiting on it",
    );
    let event = &resolved[0];
    assert_eq!(event.get("approved").map(String::as_str), Some("true"));
    assert_eq!(event.get("resolved_by").map(String::as_str), Some("admin"));
    assert_eq!(event.get("target").map(String::as_str), Some("a-target"));
}

/// A refusal is not the user's doing, so the use the question held goes back
/// to the ticket.
#[tokio::test]
async fn a_rejection_gives_the_use_back() {
    let db = migrated_db().await;
    let ticket_id = ticket_with_uses(&db, 0).await;

    let session_id = UserSessionId(Uuid::new_v4());
    let mut subject = plain_subject("a-target");
    subject.ticket_id = Some(ticket_id);
    advertise_row(&db, session_id, &subject).await;

    assert!(
        record_decision(
            &db,
            session_id,
            ApprovalKind::Admin,
            "a-target",
            ApprovalDecision::Rejected,
            admin_actor(),
        )
        .await
        .unwrap()
    );
    assert_eq!(uses_left(&db, ticket_id).await, Some(1));
}

/// Delivering recorded self-approval decisions to the auth state they were
/// asked for. Needs a real `Services` because delivery spans the store and the
/// rows; everything heavy in it just wraps the same in-memory database.
pub(crate) mod delivery {
    use std::path::PathBuf;
    use std::sync::Arc;

    use sea_orm::ActiveModelTrait;
    use tokio::sync::Mutex;
    use warpgate_common::auth::{
        AuthResult, AuthState, CredentialKind, CredentialPolicy, CredentialPolicyResponse,
    };
    use warpgate_common::{GlobalParams, User, WarpgateConfig, WarpgateConfigStore};
    use warpgate_db_entities::Parameters;

    use super::*;
    use crate::auth_state_store::{ApprovalRequestSink, wait_for_auth_completion};
    use crate::cluster::Cluster;
    use crate::login_protection::LoginProtectionService;
    use crate::rate_limiting::RateLimiterRegistry;
    use crate::recordings::SessionRecordings;
    use crate::{AuthStateStore, DatabaseConfigProvider, Services, State};

    struct RequireWebApproval;

    impl CredentialPolicy for RequireWebApproval {
        fn is_sufficient(
            &self,
            _protocol: Protocol,
            valid_credentials: &HashSet<CredentialKind>,
        ) -> CredentialPolicyResponse {
            if valid_credentials.contains(&CredentialKind::WebUserApproval) {
                CredentialPolicyResponse::Ok
            } else {
                CredentialPolicyResponse::Need(
                    [CredentialKind::WebUserApproval].into_iter().collect(),
                )
            }
        }
    }

    pub(crate) async fn test_services(db: &DatabaseConnection) -> Services {
        let params = GlobalParams::new(PathBuf::from("/warpgate.yaml"), false).unwrap();
        let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let cluster = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
        let secret_backends = Arc::new(crate::SecretBackendRegistry::new(db.clone()));
        Services {
            db: db.clone(),
            recordings: Arc::new(SessionRecordings::new(db.clone(), &params)),
            config: Arc::new(Mutex::new(WarpgateConfig {
                store: WarpgateConfigStore::default(),
            })),
            state: State::new(db, &rate_limiter_registry, cluster.node_id),
            cluster,
            rate_limiter_registry,
            config_provider: Arc::new(DatabaseConfigProvider::new(db).into()),
            auth_state_store: Arc::new(Mutex::new(AuthStateStore::without_request_recording())),
            admin_token: Arc::new(None),
            login_protection: Arc::new(LoginProtectionService::new(db.clone()).await.unwrap()),
            global_params: Arc::new(params),
            listener_status: Default::default(),
            secret_backends,
            live_streams: Default::default(),
            viewer_slots: Default::default(),
            pending_revocations: Default::default(),
        }
    }

    fn user_subject(session_id: UserSessionId, user: &User, target: &str) -> ApprovalSubject {
        let mut subject = plain_subject(target);
        subject.kind = ApprovalKind::User;
        subject.session_id = session_id;
        subject.user_info = AuthStateUserInfo {
            id: user.id,
            username: user.username.clone(),
        };
        subject
    }

    fn test_user() -> User {
        User {
            id: Uuid::new_v4(),
            username: "someone".into(),
            description: String::new(),
            credential_policy: None,
            rate_limit_bytes_per_second: None,
            ldap_server_id: None,
            allowed_ip_ranges: None,
        }
    }

    async fn decide(db: &DatabaseConnection, session_id: UserSessionId, target: &str) -> bool {
        record_decision(
            db,
            session_id,
            ApprovalKind::User,
            target,
            ApprovalDecision::Approved(ApprovalScope::Once),
            admin_actor(),
        )
        .await
        .unwrap()
    }

    async fn user_row(
        db: &DatabaseConnection,
        session_id: UserSessionId,
        target: &str,
    ) -> SessionApprovalRequest::Model {
        let which = SessionApprovalRequest::Key::new(session_id, ApprovalKind::User, target);
        SessionApprovalRequest::Entity::find()
            .filter(which.into_condition())
            .one(db)
            .await
            .unwrap()
            .expect("the request should still exist")
    }

    /// An auth state answers for one target at a time while its session's rows
    /// keep one question per target. An answer given to a question the state
    /// has moved on from must not satisfy the question it is asking now, and
    /// must not take the live question's row with it when it is put away.
    #[tokio::test]
    async fn an_answer_to_a_superseded_question_is_not_delivered_to_the_current_one() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let session_id = UserSessionId(Uuid::new_v4());
        let user = test_user();

        // The question the state has since moved on from, and the current one.
        let node = services.cluster.node_id;
        advertise_row_on(
            &db,
            node,
            session_id,
            &user_subject(session_id, &user, "alpha"),
        )
        .await;
        advertise_row_on(
            &db,
            node,
            session_id,
            &user_subject(session_id, &user, "beta"),
        )
        .await;

        let state_arc = services.auth_state_store.lock().await.create(
            &session_id,
            &user,
            Protocol::Ssh,
            "beta",
            Box::new(RequireWebApproval),
            None,
        );

        assert!(decide(&db, session_id, "alpha").await);
        services
            .apply_recorded_user_decision(&session_id)
            .await
            .unwrap();

        // Alpha's answer satisfies nothing...
        assert!(matches!(
            state_arc.lock().await.verify(),
            AuthResult::Need(ref kinds) if kinds.contains(&CredentialKind::WebUserApproval)
        ));
        // ...its row is stamped as picked up so it stops being re-offered...
        assert!(
            user_row(&db, session_id, "alpha")
                .await
                .consumed_at
                .is_some()
        );
        // ...and the live question is untouched: still pending, still deliverable.
        let beta = user_row(&db, session_id, "beta").await;
        assert_eq!(
            beta.status,
            SessionApprovalRequest::ApprovalRequestStatus::Pending
        );
        assert!(beta.consumed_at.is_none());

        // The current question's own answer still gets through.
        assert!(decide(&db, session_id, "beta").await);
        services
            .apply_recorded_user_decision(&session_id)
            .await
            .unwrap();
        assert!(matches!(
            state_arc.lock().await.verify(),
            AuthResult::Accepted { .. }
        ));
        assert!(
            user_row(&db, session_id, "beta")
                .await
                .consumed_at
                .is_some()
        );
    }

    /// A step-up SSO re-check must not be satisfied by a remembered approval,
    /// nor counted as one. The first half is the control: the same remembered
    /// approval does let an ordinary web-approval login through, so the
    /// second half fails for the guard's reason and not the fixture's.
    /// Remove the step-up guard in `try_web_approval_bypass` and the second
    /// half fails.
    #[tokio::test]
    async fn step_up_need_is_not_satisfiable_by_a_recent_approval() {
        use sea_orm::ActiveModelTrait;
        use warpgate_db_entities::Parameters;

        let db = migrated_db().await;
        let services = test_services(&db).await;
        let mut parameters: Parameters::ActiveModel =
            Parameters::Entity::get(&db).await.unwrap().into();
        parameters.web_approval_grace_period_seconds = Set(Some(3600));
        parameters.update(&db).await.unwrap();

        let user = test_user();
        let remote_ip: std::net::IpAddr = "10.0.0.5".parse().unwrap();

        // An earlier session's approval, remembered for this target.
        let earlier = UserSessionId(Uuid::new_v4());
        let subject = ApprovalSubject {
            remote_ip: Some(remote_ip),
            remember_by: RememberApprovalBy::from_credentials(vec![]),
            ..user_subject(earlier, &user, "a-target")
        };
        advertise_row_on(&db, services.cluster.node_id, earlier, &subject).await;
        assert!(
            record_decision(
                &db,
                earlier,
                ApprovalKind::User,
                "a-target",
                ApprovalDecision::Approved(ApprovalScope::Target),
                admin_actor(),
            )
            .await
            .unwrap()
        );

        let new_state = |session_id: UserSessionId| {
            let services = services.clone();
            let user = user.clone();
            async move {
                services.auth_state_store.lock().await.create(
                    &session_id,
                    &user,
                    Protocol::Ssh,
                    "a-target",
                    Box::new(RequireWebApproval),
                    Some(remote_ip),
                )
            }
        };

        // Control: an ordinary web-approval login is let through, marked as
        // bypassed.
        let plain = new_state(UserSessionId(Uuid::new_v4())).await;
        assert!(services.try_web_approval_bypass(&plain).await.unwrap());
        assert!(plain.lock().await.web_approval_from_grace_bypass());
        assert!(matches!(
            plain.lock().await.verify(),
            AuthResult::Accepted { .. }
        ));

        // A pending step-up is not satisfied by it.
        let stepped_up = new_state(UserSessionId(Uuid::new_v4())).await;
        stepped_up.lock().await.require_step_up();
        assert!(!services.try_web_approval_bypass(&stepped_up).await.unwrap());
        let state = stepped_up.lock().await;
        assert!(!state.has_real_web_approval());
        assert!(!state.web_approval_from_grace_bypass());
        assert!(matches!(
            state.verify(),
            AuthResult::Need(ref kinds) if kinds.contains(&CredentialKind::WebUserApproval)
        ));
    }

    /// A fresh attempt on the same connection can take the session's state
    /// over for a different user. An answer given about the previous user's
    /// login must not satisfy the new user's — same session, same target,
    /// different question.
    #[tokio::test]
    async fn an_answer_about_one_user_is_not_delivered_to_another() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let session_id = UserSessionId(Uuid::new_v4());
        let asked_about = test_user();

        advertise_row_on(
            &db,
            services.cluster.node_id,
            session_id,
            &user_subject(session_id, &asked_about, "a-target"),
        )
        .await;

        // The state was since rebuilt for a different user.
        let state_arc = services.auth_state_store.lock().await.create(
            &session_id,
            &test_user(),
            Protocol::Ssh,
            "a-target",
            Box::new(RequireWebApproval),
            None,
        );

        assert!(decide(&db, session_id, "a-target").await);
        services
            .apply_recorded_user_decision(&session_id)
            .await
            .unwrap();

        assert!(matches!(
            state_arc.lock().await.verify(),
            AuthResult::Need(ref kinds) if kinds.contains(&CredentialKind::WebUserApproval)
        ));
        assert!(
            user_row(&db, session_id, "a-target")
                .await
                .consumed_at
                .is_some()
        );
    }

    async fn allow_web_approval_caching(db: &DatabaseConnection) {
        let params = Parameters::Entity::get(db).await.unwrap();
        Parameters::ActiveModel {
            web_approval_grace_period_seconds: Set(Some(3600)),
            ..params.into()
        }
        .update(db)
        .await
        .unwrap();
    }

    /// Records an approval for what `state_arc` asks, as the user's earlier
    /// session would have left it.
    async fn remember_approval_for(db: &DatabaseConnection, state_arc: &Arc<Mutex<AuthState>>) {
        let subject = ApprovalSubject::from_auth_state(&*state_arc.lock().await);
        let earlier = UserSessionId(Uuid::new_v4());
        advertise_row_on(db, NodeId(Uuid::new_v4()), earlier, &subject).await;
        assert!(
            record_decision(
                db,
                earlier,
                ApprovalKind::User,
                &subject.target_name,
                ApprovalDecision::Approved(ApprovalScope::Target),
                ApprovalActor {
                    username: Some(subject.user_info.username.clone()),
                    user_id: subject.user_info.id,
                    sso_at: None,
                },
            )
            .await
            .unwrap()
        );
    }

    fn remembered_ip() -> Option<std::net::IpAddr> {
        Some("10.0.0.1".parse().unwrap())
    }

    /// A policy asking for the approval alongside a password puts the request
    /// up before the password is in; once the password lands and a remembered
    /// approval settles the ask, the request must come down — nobody is
    /// waiting on a decision.
    #[tokio::test]
    async fn a_remembered_approval_withdraws_the_advertised_request() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        allow_web_approval_caching(&db).await;
        let user = test_user();
        let session_id = UserSessionId(Uuid::new_v4());
        let node = services.cluster.node_id;

        let state_arc = services.auth_state_store.lock().await.create(
            &session_id,
            &user,
            Protocol::Ssh,
            "a-target",
            Box::new(RequireWebApproval),
            remembered_ip(),
        );
        remember_approval_for(&db, &state_arc).await;

        assert!(advertise_user_request(&db, node, &state_arc).await.unwrap());
        assert_eq!(
            user_row(&db, session_id, "a-target").await.status,
            SessionApprovalRequest::ApprovalRequestStatus::Pending
        );

        assert!(services.try_web_approval_bypass(&state_arc).await.unwrap());
        assert!(matches!(
            state_arc.lock().await.verify(),
            AuthResult::Accepted { .. }
        ));
        assert_eq!(
            user_row(&db, session_id, "a-target").await.status,
            SessionApprovalRequest::ApprovalRequestStatus::Abandoned
        );
        // A settled ask is not put back up by a late advertiser.
        assert!(!advertise_user_request(&db, node, &state_arc).await.unwrap());
    }

    /// With the approval remembered, the login is settled before any request
    /// is put up, so the browser never sees one.
    #[tokio::test]
    async fn a_remembered_approval_is_never_advertised() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        allow_web_approval_caching(&db).await;
        let user = test_user();

        let earlier = services.auth_state_store.lock().await.create(
            &UserSessionId(Uuid::new_v4()),
            &user,
            Protocol::Ssh,
            "a-target",
            Box::new(RequireWebApproval),
            remembered_ip(),
        );
        remember_approval_for(&db, &earlier).await;

        let mut recording_store = AuthStateStore::new(ApprovalRequestSink {
            db: db.clone(),
            cluster: services.cluster.clone(),
        });
        let session_id = UserSessionId(Uuid::new_v4());
        let state_arc = recording_store.create(
            &session_id,
            &user,
            Protocol::Ssh,
            "a-target",
            Box::new(RequireWebApproval),
            remembered_ip(),
        );

        let outcome =
            tokio::time::timeout(Duration::from_secs(5), wait_for_auth_completion(&state_arc))
                .await
                .unwrap();
        assert!(matches!(outcome, AuthResult::Accepted { .. }));
        assert!(
            find_question(
                &db,
                SessionApprovalRequest::Key::new(session_id, ApprovalKind::User, "a-target"),
            )
            .await
            .unwrap()
            .is_none()
        );
    }
}

// --- The polled gate: one row read per request -------------------------------

mod polled_gate {
    use warpgate_common::{Target, TargetHTTPOptions, TargetOptions, Tls};

    use super::delivery::test_services;
    use super::*;
    use crate::Services;

    fn gated_target(name: &str) -> Target {
        Target {
            id: Uuid::new_v4(),
            name: name.into(),
            description: String::new(),
            allow_roles: vec![],
            options: TargetOptions::Http(TargetHTTPOptions {
                url: "http://target".into(),
                tls: Tls::default(),
                headers: Default::default(),
                external_host: None,
                public: false,
                unix_socket: None,
                signed_statement: false,
                single_websocket: false,
                path_allowlist: None,
                websocket_paths: None,
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: true,
            ticket_max_uses: None,
        }
    }

    fn someone() -> AuthStateUserInfo {
        AuthStateUserInfo {
            id: Uuid::new_v4(),
            username: "someone".into(),
        }
    }

    async fn poll(
        services: &Services,
        session_id: UserSessionId,
        user_info: &AuthStateUserInfo,
        target: &str,
    ) -> PolledGate {
        services
            .poll_admin_approval(
                crate::TargetAuthorization::for_test(
                    user_info.clone(),
                    gated_target(target),
                    Protocol::Http,
                ),
                session_id,
                GatedConnection {
                    remote_ip: None,
                    credentials: RememberApprovalBy::Nothing,
                },
            )
            .await
            .unwrap()
    }

    /// An ungated target admits without a question, and the use spent at
    /// authentication simply stands — there is no guard left to mis-drop it
    /// back, which is what once made a one-use ticket to an ungated target
    /// effectively unlimited.
    #[tokio::test]
    async fn an_ungated_admission_keeps_the_tickets_spend() {
        let db = migrated_db().await;
        audit_events();
        let services = test_services(&db).await;
        // Spent at authentication: the fixture's 0 is the post-spend state.
        let ticket_id = ticket_with_uses(&db, 0).await;

        let mut target = gated_target("open");
        target.require_approval = false;
        let gate = services
            .poll_admin_approval(
                crate::TargetAuthorization::for_ticket_session(
                    someone(),
                    target,
                    Some(ticket_id),
                    Protocol::Http,
                )
                .unwrap(),
                UserSessionId(Uuid::new_v4()),
                GatedConnection {
                    remote_ip: None,
                    credentials: RememberApprovalBy::Nothing,
                },
            )
            .await
            .unwrap();

        assert!(matches!(gate, PolledGate::Approved(_)));
        assert_eq!(uses_left(&db, ticket_id).await, Some(0));
    }

    /// A poll whose re-ask cannot be paid for is a denial, not an eternal
    /// "waiting": the client is turned away the moment the ticket runs dry,
    /// instead of polling a question nobody opened.
    #[tokio::test]
    async fn a_poll_on_an_exhausted_ticket_is_denied() {
        use SessionApprovalRequest::UndecidedApprovalRequestStatus;

        let db = migrated_db().await;
        audit_events();
        let services = test_services(&db).await;
        let ticket_id = ticket_with_uses(&db, 0).await;
        let session_id = UserSessionId(Uuid::new_v4());
        let user_info = someone();

        let authorization = || {
            crate::TargetAuthorization::for_ticket_session(
                user_info.clone(),
                gated_target("prod"),
                Some(ticket_id),
                Protocol::Http,
            )
            .unwrap()
        };
        let connection = || GatedConnection {
            remote_ip: None,
            credentials: RememberApprovalBy::Nothing,
        };

        // First ask: paid for by the authentication-time spend.
        assert!(matches!(
            services
                .poll_admin_approval(authorization(), session_id, connection())
                .await
                .unwrap(),
            PolledGate::Pending
        ));
        // The question times out (refunding), and the refunded use goes
        // elsewhere before the next poll.
        assert!(
            SessionApprovalRequest::close_request(
                &db,
                session_id,
                ApprovalKind::Admin,
                "prod",
                UndecidedApprovalRequestStatus::TimedOut,
            )
            .await
            .unwrap()
        );
        warpgate_db_entities::Ticket::spend_use(&db, ticket_id)
            .await
            .unwrap();

        assert!(matches!(
            services
                .poll_admin_approval(authorization(), session_id, connection())
                .await
                .unwrap(),
            PolledGate::Refused
        ));
    }

    /// The client's retry cadence is the poll, so the same session returns
    /// every few seconds for the whole window. Only the first arrival asks:
    /// a repeat must neither announce again nor touch `started` — that is the
    /// reap clock and the timeout anchor, and refreshing it would let a
    /// polite client extend its own approval window forever.
    #[tokio::test]
    async fn a_poll_asks_once_and_repeats_leave_the_question_alone() {
        let db = migrated_db().await;
        audit_events();
        let services = test_services(&db).await;
        let session_id = UserSessionId(Uuid::new_v4());
        let user_info = someone();

        assert!(matches!(
            poll(&services, session_id, &user_info, "prod").await,
            PolledGate::Pending
        ));
        let asked = find_question(
            &db,
            SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "prod"),
        )
        .await
        .unwrap()
        .expect("the first poll should have asked");

        for _ in 0..3 {
            assert!(matches!(
                poll(&services, session_id, &user_info, "prod").await,
                PolledGate::Pending
            ));
        }

        let after = find_question(
            &db,
            SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "prod"),
        )
        .await
        .unwrap()
        .expect("the question should still stand");
        assert_eq!(
            after.started, asked.started,
            "a repeat poll must not reset the question's clock",
        );
        assert_eq!(
            audited_for(session_id, "SessionApprovalRequested1").len(),
            1,
            "one asking, one announcement",
        );
    }

    /// The row carries the answer, so the poll that finds one delivers it —
    /// and keeps delivering it, in both directions.
    #[tokio::test]
    async fn a_poll_delivers_the_recorded_decision_durably() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let user_info = someone();

        let approved_session = UserSessionId(Uuid::new_v4());
        assert!(matches!(
            poll(&services, approved_session, &user_info, "prod").await,
            PolledGate::Pending
        ));
        assert!(approve(&db, approved_session, "prod").await);
        assert!(matches!(
            poll(&services, approved_session, &user_info, "prod").await,
            PolledGate::Approved(_)
        ));
        assert!(
            find_question(
                &db,
                SessionApprovalRequest::Key::new(approved_session, ApprovalKind::Admin, "prod"),
            )
            .await
            .unwrap()
            .expect("the answered row is the record")
            .consumed_at
            .is_some(),
            "delivering the answer stamps it picked up",
        );
        assert!(matches!(
            poll(&services, approved_session, &user_info, "prod").await,
            PolledGate::Approved(_)
        ));

        let denied_session = UserSessionId(Uuid::new_v4());
        assert!(matches!(
            poll(&services, denied_session, &user_info, "prod").await,
            PolledGate::Pending
        ));
        assert!(
            record_decision(
                &db,
                denied_session,
                ApprovalKind::Admin,
                "prod",
                ApprovalDecision::Rejected,
                admin_actor(),
            )
            .await
            .unwrap()
        );
        for _ in 0..2 {
            assert!(matches!(
                poll(&services, denied_session, &user_info, "prod").await,
                PolledGate::Refused
            ));
        }
    }

    /// Expiry needs no waiter: the poll that finds the window run out closes
    /// the question as timed out — auditing what a blocking wait's deadline
    /// would have — and asks afresh, so an administrator who missed the first
    /// window gets a live question rather than a stale one.
    #[tokio::test]
    async fn a_poll_times_out_an_expired_question_and_asks_afresh() {
        let db = migrated_db().await;
        audit_events();
        let services = test_services(&db).await;
        let session_id = UserSessionId(Uuid::new_v4());
        let user_info = someone();

        assert!(matches!(
            poll(&services, session_id, &user_info, "prod").await,
            PolledGate::Pending
        ));
        // Far past any window: the default timeout is the auth-state TTL.
        backdate_request(&db, session_id, Duration::from_secs(24 * 3600)).await;

        assert!(matches!(
            poll(&services, session_id, &user_info, "prod").await,
            PolledGate::Pending
        ));

        assert_eq!(
            status_of(&db, session_id, "prod").await,
            SessionApprovalRequest::ApprovalRequestStatus::Pending,
            "the expired question must have been asked afresh",
        );
        assert_eq!(
            audited_for(session_id, "SessionApprovalTimedOut1").len(),
            1,
            "the expiry itself must reach the audit trail",
        );
        assert_eq!(
            audited_for(session_id, "SessionApprovalRequested1").len(),
            2,
            "two askings, two announcements",
        );
    }

    /// A standing decision is reused, not re-asked — and *announcing* nothing
    /// is part of that: a gate that finds the answer already on the row must
    /// not put a `SessionApprovalRequested1` in the audit trail or ping the
    /// inbox for a question nobody is being asked.
    #[tokio::test]
    async fn a_standing_decision_is_reused_without_announcing() {
        let db = migrated_db().await;
        audit_events();
        let services = test_services(&db).await;
        let session_id = UserSessionId(Uuid::new_v4());
        let user_info = someone();

        assert!(matches!(
            poll(&services, session_id, &user_info, "prod").await,
            PolledGate::Pending
        ));
        assert!(approve(&db, session_id, "prod").await);

        // The blocking shape re-entering the same question: announce finds the
        // decision standing, and the wait reads it straight back.
        let outcome: GateOutcome = services
            .require_admin_approval(
                crate::TargetAuthorization::for_test(
                    user_info.clone(),
                    gated_target("prod"),
                    Protocol::Http,
                ),
                session_id,
                GatedConnection {
                    remote_ip: None,
                    credentials: RememberApprovalBy::Nothing,
                },
                || async { Ok::<_, WarpgateError>(()) },
            )
            .await
            .unwrap();
        assert!(matches!(outcome, GateOutcome::Approved(_)));

        assert_eq!(
            audited_for(session_id, "SessionApprovalRequested1").len(),
            1,
            "only the original asking may announce",
        );
    }

    /// What the advertiser reports is what the announcement decision rides on.
    #[tokio::test]
    async fn advertising_reports_what_it_did() {
        let db = migrated_db().await;
        let session_id = UserSessionId(Uuid::new_v4());
        let mut subject = plain_subject("prod");
        subject.session_id = session_id;
        let node = NodeId(Uuid::new_v4());

        let advertise = || super::super::wait::advertise_admin_request(&db, node, &subject);
        let started = || async {
            find_question(
                &db,
                SessionApprovalRequest::Key::new(session_id, ApprovalKind::Admin, "prod"),
            )
            .await
            .unwrap()
            .expect("the question should exist")
            .started
        };

        assert_eq!(advertise().await.unwrap(), Advertised::Asked);
        let asked_at = started().await;
        assert_eq!(advertise().await.unwrap(), Advertised::AlreadyAdvertised);
        assert_eq!(
            started().await,
            asked_at,
            "refreshing a live question must not reset its clock — that is the \
             reap anchor and the timeout anchor, and a re-advertise every few \
             seconds would push the window out forever",
        );

        close_request(
            &db,
            session_id,
            ApprovalKind::Admin,
            "prod",
            SessionApprovalRequest::UndecidedApprovalRequestStatus::TimedOut,
        )
        .await
        .unwrap();
        assert_eq!(
            advertise().await.unwrap(),
            Advertised::Asked,
            "a question that ended unanswered is asked afresh",
        );

        assert!(approve(&db, session_id, "prod").await);
        assert_eq!(
            advertise().await.unwrap(),
            Advertised::AlreadyAdvertised,
            "an answer on the row is not overwritten by asking again",
        );
    }
}

/// Kept from 3176929f, whose own ticket-delete path v0.30.0's
/// `Services::delete_ticket_closing_sessions` replaced: deleting a ticket ends
/// the sessions it opened in the database, so an HTTP cookie can no longer use
/// them, and leaves every other session open.
mod ticket_deletion {
    use sea_orm::ActiveModelTrait;
    use warpgate_common::TargetSessionId;
    use warpgate_db_entities::{PendingSessionClose, TargetSession, Ticket, UserSession};

    use super::*;

    async fn session_with_target_session(
        db: &DatabaseConnection,
        target_id: Uuid,
        ticket_id: Option<Uuid>,
    ) -> UserSessionId {
        let session_id = UserSessionId(Uuid::new_v4());
        UserSession::ActiveModel {
            id: Set(session_id),
            username: Set(Some("alice".into())),
            user_id: Set(None),
            remote_address: Set("127.0.0.1:22".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("HTTP".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        TargetSession::ActiveModel {
            id: Set(TargetSessionId(Uuid::new_v4())),
            user_session_id: Set(session_id),
            target_snapshot: Set(r#"{"name":"web"}"#.into()),
            target_id: Set(target_id),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            ticket_id: Set(ticket_id),
            node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        session_id
    }

    async fn ended(db: &DatabaseConnection, id: UserSessionId) -> bool {
        UserSession::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ended
            .is_some()
    }

    async fn bare_user_session(db: &DatabaseConnection) -> UserSessionId {
        let session_id = UserSessionId(Uuid::new_v4());
        UserSession::ActiveModel {
            id: Set(session_id),
            username: Set(Some("alice".into())),
            user_id: Set(None),
            remote_address: Set("127.0.0.1:22".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("HTTP".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        session_id
    }

    /// Registers a target session the way a protocol does once a ticket has
    /// admitted the connection.
    async fn open_under_ticket(
        db: &DatabaseConnection,
        session_id: UserSessionId,
        ticket_id: Uuid,
    ) -> Result<(), WarpgateError> {
        open_under_ticket_as(db, session_id, ticket_id, Uuid::new_v4(), Uuid::new_v4()).await
    }

    /// [`open_under_ticket`] for a given user and target, which a role-access
    /// ticket's check of the user's roles needs.
    async fn open_under_ticket_as(
        db: &DatabaseConnection,
        session_id: UserSessionId,
        ticket_id: Uuid,
        user_id: Uuid,
        target_id: Uuid,
    ) -> Result<(), WarpgateError> {
        open_as(db, session_id, Some(ticket_id), false, user_id, target_id).await
    }

    /// Registers a target session with no ticket, admitted on the user's role
    /// access to the target.
    async fn open_on_role_access_as(
        db: &DatabaseConnection,
        session_id: UserSessionId,
        user_id: Uuid,
        target_id: Uuid,
    ) -> Result<(), WarpgateError> {
        open_as(db, session_id, None, true, user_id, target_id).await
    }

    async fn open_as(
        db: &DatabaseConnection,
        session_id: UserSessionId,
        ticket_id: Option<Uuid>,
        role_access: bool,
        user_id: Uuid,
        target_id: Uuid,
    ) -> Result<(), WarpgateError> {
        use warpgate_common::{Target, TargetHTTPOptions, TargetOptions, TargetSessionId, Tls};

        let target = Target {
            id: target_id,
            name: "web".into(),
            description: String::new(),
            allow_roles: vec![],
            options: TargetOptions::Http(TargetHTTPOptions {
                url: "http://target".into(),
                tls: Tls::default(),
                headers: Default::default(),
                external_host: None,
                public: false,
                unix_socket: None,
                signed_statement: false,
                single_websocket: false,
                path_allowlist: None,
                websocket_paths: None,
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
        };
        TargetSession::open_or_lookup(
            db,
            TargetSessionId(Uuid::new_v4()),
            session_id,
            &target,
            None,
            ticket_id,
            role_access,
            &AuthStateUserInfo {
                id: user_id,
                username: "alice".into(),
            },
        )
        .await
        .map(|_| ())
    }

    /// A seeded ticket of the given origin, with a role that grants its target
    /// held by its user. Returns the ticket, the user, the target and the role.
    async fn ticket_with_the_users_role(
        db: &DatabaseConnection,
        origin: Ticket::TicketOrigin,
    ) -> (Uuid, Uuid, Uuid, Uuid) {
        use warpgate_db_entities::{Role, TargetRoleAssignment, UserRoleAssignment};

        let ticket_id = seed_ticket(db, None, None).await;
        let ticket = Ticket::Entity::find_by_id(ticket_id)
            .one(db)
            .await
            .unwrap()
            .unwrap();
        Ticket::ActiveModel {
            id: Set(ticket_id),
            origin: Set(origin),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();

        let role_id = Uuid::new_v4();
        Role::ActiveModel {
            id: Set(role_id),
            name: Set(format!("role-{role_id}")),
            description: Set(String::new()),
            is_default: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(ticket.target_id),
            role_id: Set(role_id),
        }
        .insert(db)
        .await
        .unwrap();
        UserRoleAssignment::ActiveModel {
            user_id: Set(ticket.user_id),
            role_id: Set(role_id),
            granted_at: Set(Some(OffsetDateTime::now_utc())),
            expires_at: Set(None),
            revoked_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        (ticket_id, ticket.user_id, ticket.target_id, role_id)
    }

    async fn set_role_revoked(db: &DatabaseConnection, user_id: Uuid, role_id: Uuid, on: bool) {
        warpgate_db_entities::UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            revoked_at: Set(on.then(OffsetDateTime::now_utc)),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
    }

    async fn target_session_rows(db: &DatabaseConnection, id: UserSessionId) -> usize {
        TargetSession::Entity::find()
            .filter(TargetSession::Column::UserSessionId.eq(id))
            .all(db)
            .await
            .unwrap()
            .len()
    }

    /// The delete and the open both lock the ticket row, so they run one
    /// after the other. Run the open second: it must be refused and leave no
    /// session behind, rather than registering a session whose ticket is gone
    /// and which the delete, having already collected its sessions, never
    /// closes.
    #[tokio::test]
    async fn a_session_is_not_opened_under_a_ticket_that_was_deleted() {
        let db = migrated_db().await;
        let services = super::delivery::test_services(&db).await;
        let ticket_id = seed_ticket(&db, None, None).await;
        let session = bare_user_session(&db).await;

        services
            .delete_ticket_closing_sessions(ticket_id)
            .await
            .unwrap();

        let opened = open_under_ticket(&db, session, ticket_id).await;
        assert!(
            matches!(opened, Err(WarpgateError::InvalidTicket(id)) if id == ticket_id),
            "{opened:?}",
        );
        assert_eq!(target_session_rows(&db, session).await, 0);
    }

    /// A session under a role-access ticket is refused, and leaves no target
    /// session, once the user's role that grants the target is revoked; it is
    /// admitted while the role is held. An admin-approved or admin-issued
    /// ticket is not tied to the role and is admitted either way.
    #[tokio::test]
    async fn a_role_access_ticket_opens_a_session_only_while_the_user_holds_the_role() {
        use warpgate_db_entities::Ticket::TicketOrigin;

        let db = migrated_db().await;

        for (origin, needs_role) in [
            (TicketOrigin::RoleAccess, true),
            (TicketOrigin::AdminApproved, false),
            (TicketOrigin::AdminIssued, false),
        ] {
            let (ticket_id, user_id, target_id, role_id) =
                ticket_with_the_users_role(&db, origin).await;
            let session = bare_user_session(&db).await;

            set_role_revoked(&db, user_id, role_id, true).await;
            let revoked = open_under_ticket_as(&db, session, ticket_id, user_id, target_id).await;
            if needs_role {
                assert!(
                    matches!(revoked, Err(WarpgateError::InvalidTicket(id)) if id == ticket_id),
                    "{origin:?}: {revoked:?}",
                );
                assert_eq!(target_session_rows(&db, session).await, 0, "{origin:?}");

                set_role_revoked(&db, user_id, role_id, false).await;
                open_under_ticket_as(&db, session, ticket_id, user_id, target_id)
                    .await
                    .unwrap();
            } else {
                revoked.unwrap();
            }
            assert_eq!(target_session_rows(&db, session).await, 1, "{origin:?}");
        }
    }

    /// Removing the role from the target, not only revoking it from the user,
    /// refuses the open: for a role-access ticket and for a session admitted
    /// on role access with no ticket. Putting the role back admits it again.
    #[tokio::test]
    async fn a_session_is_refused_once_the_role_is_removed_from_the_target() {
        use warpgate_db_entities::TargetRoleAssignment;
        use warpgate_db_entities::Ticket::TicketOrigin;

        let db = migrated_db().await;
        let (ticket_id, user_id, target_id, role_id) =
            ticket_with_the_users_role(&db, TicketOrigin::RoleAccess).await;
        let ticket_session = bare_user_session(&db).await;
        let ticketless_session = bare_user_session(&db).await;

        TargetRoleAssignment::Entity::delete_many()
            .filter(TargetRoleAssignment::Column::TargetId.eq(target_id))
            .filter(TargetRoleAssignment::Column::RoleId.eq(role_id))
            .exec(&db)
            .await
            .unwrap();

        let by_ticket =
            open_under_ticket_as(&db, ticket_session, ticket_id, user_id, target_id).await;
        assert!(
            matches!(by_ticket, Err(WarpgateError::InvalidTicket(id)) if id == ticket_id),
            "{by_ticket:?}",
        );
        let by_role = open_on_role_access_as(&db, ticketless_session, user_id, target_id).await;
        assert!(
            matches!(by_role, Err(WarpgateError::InvalidTarget)),
            "{by_role:?}",
        );
        assert_eq!(target_session_rows(&db, ticket_session).await, 0);
        assert_eq!(target_session_rows(&db, ticketless_session).await, 0);

        TargetRoleAssignment::ActiveModel {
            target_id: Set(target_id),
            role_id: Set(role_id),
        }
        .insert(&db)
        .await
        .unwrap();
        open_under_ticket_as(&db, ticket_session, ticket_id, user_id, target_id)
            .await
            .unwrap();
        open_on_role_access_as(&db, ticketless_session, user_id, target_id)
            .await
            .unwrap();
    }

    /// A session admitted on role access with no ticket is refused, and
    /// leaves no target session, once the role is revoked; it is admitted
    /// while the role is held.
    #[tokio::test]
    async fn a_role_access_session_without_a_ticket_opens_only_while_the_user_holds_the_role() {
        use warpgate_db_entities::Ticket::TicketOrigin;

        let db = migrated_db().await;
        let (_, user_id, target_id, role_id) =
            ticket_with_the_users_role(&db, TicketOrigin::RoleAccess).await;
        let session = bare_user_session(&db).await;

        set_role_revoked(&db, user_id, role_id, true).await;
        let revoked = open_on_role_access_as(&db, session, user_id, target_id).await;
        assert!(
            matches!(revoked, Err(WarpgateError::InvalidTarget)),
            "{revoked:?}",
        );
        assert_eq!(target_session_rows(&db, session).await, 0);

        set_role_revoked(&db, user_id, role_id, false).await;
        open_on_role_access_as(&db, session, user_id, target_id)
            .await
            .unwrap();
        assert_eq!(target_session_rows(&db, session).await, 1);
    }

    async fn set_role_expiry(
        db: &DatabaseConnection,
        user_id: Uuid,
        role_id: Uuid,
        expires_at: Option<OffsetDateTime>,
    ) {
        warpgate_db_entities::UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            expires_at: Set(expires_at),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
    }

    /// A role that has just expired is refused, for a role-access ticket and
    /// for role access with no ticket; one expiring later is admitted.
    #[tokio::test]
    async fn a_session_is_refused_once_the_role_has_expired() {
        use time::Duration;
        use warpgate_db_entities::Ticket::TicketOrigin;

        let db = migrated_db().await;
        let (ticket_id, user_id, target_id, role_id) =
            ticket_with_the_users_role(&db, TicketOrigin::RoleAccess).await;
        let session = bare_user_session(&db).await;

        set_role_expiry(
            &db,
            user_id,
            role_id,
            Some(OffsetDateTime::now_utc() - Duration::milliseconds(1)),
        )
        .await;
        let by_ticket = open_under_ticket_as(&db, session, ticket_id, user_id, target_id).await;
        assert!(
            matches!(by_ticket, Err(WarpgateError::InvalidTicket(id)) if id == ticket_id),
            "{by_ticket:?}",
        );
        let by_role = open_on_role_access_as(&db, session, user_id, target_id).await;
        assert!(
            matches!(by_role, Err(WarpgateError::InvalidTarget)),
            "{by_role:?}",
        );
        assert_eq!(target_session_rows(&db, session).await, 0);

        set_role_expiry(
            &db,
            user_id,
            role_id,
            Some(OffsetDateTime::now_utc() + Duration::hours(1)),
        )
        .await;
        open_on_role_access_as(&db, session, user_id, target_id)
            .await
            .unwrap();
    }

    /// The expiry is compared with the time the clock given to
    /// `has_active_access_locked_at` reads: a clock reading before the expiry
    /// admits, and one reading at the expiry or after it refuses (expired at
    /// its instant, as the sweep counts it). This does not show that the
    /// clock is read after the row lock is taken; the real-backend test in
    /// `tests/test_ticket_row_lock.py` covers that.
    #[tokio::test]
    async fn the_locked_access_check_compares_expiry_with_the_clock_it_is_given() {
        use sea_orm::TransactionTrait;
        use time::Duration;
        use warpgate_db_entities::Ticket::TicketOrigin;
        use warpgate_db_entities::UserRoleAssignment;

        let db = migrated_db().await;
        let (_, user_id, target_id, role_id) =
            ticket_with_the_users_role(&db, TicketOrigin::RoleAccess).await;
        let expires_at = OffsetDateTime::now_utc() + Duration::hours(1);
        set_role_expiry(&db, user_id, role_id, Some(expires_at)).await;

        let held_at = |clock_reads: OffsetDateTime| {
            let db = db.clone();
            async move {
                let transaction = db.begin().await.unwrap();
                let held = UserRoleAssignment::Entity::has_active_access_locked_at(
                    &transaction,
                    user_id,
                    target_id,
                    || clock_reads,
                )
                .await
                .unwrap();
                transaction.rollback().await.unwrap();
                held
            }
        };
        assert!(held_at(expires_at - Duration::nanoseconds(1)).await);
        assert!(!held_at(expires_at).await);
        assert!(!held_at(expires_at + Duration::seconds(50)).await);
    }

    /// The other order: the open committed first, so the delete finds the
    /// session and ends it.
    #[tokio::test]
    async fn a_session_opened_under_a_ticket_is_closed_when_the_ticket_is_deleted() {
        let db = migrated_db().await;
        let services = super::delivery::test_services(&db).await;
        let ticket_id = seed_ticket(&db, None, None).await;
        let session = bare_user_session(&db).await;

        open_under_ticket(&db, session, ticket_id).await.unwrap();
        assert!(!ended(&db, session).await);

        services
            .delete_ticket_closing_sessions(ticket_id)
            .await
            .unwrap();

        assert!(ended(&db, session).await);
    }

    /// The delete commits before the sessions are closed. If the close fails,
    /// the ticket row is gone and nothing can find the sessions again by it,
    /// so the close is queued and the sweep's retry ends them.
    #[tokio::test]
    async fn a_close_that_fails_after_a_ticket_delete_is_retried() {
        use sea_orm::ConnectionTrait;

        let db = migrated_db().await;
        let services = super::delivery::test_services(&db).await;
        let ticket_id = seed_ticket(&db, None, None).await;
        let session = bare_user_session(&db).await;
        open_under_ticket(&db, session, ticket_id).await.unwrap();

        db.execute_unprepared(
            "CREATE TRIGGER fail_close BEFORE UPDATE ON user_sessions \
             BEGIN SELECT RAISE(ABORT, 'close failed'); END",
        )
        .await
        .unwrap();
        services
            .delete_ticket_closing_sessions(ticket_id)
            .await
            .unwrap();

        assert!(!ended(&db, session).await);
        assert_eq!(services.pending_revocations.closes_len(), 1);

        // Still failing: it stays queued.
        services.retry_pending_revocations().await;
        assert!(!ended(&db, session).await);
        assert_eq!(services.pending_revocations.closes_len(), 1);

        db.execute_unprepared("DROP TRIGGER fail_close")
            .await
            .unwrap();
        services.retry_pending_revocations().await;

        assert!(ended(&db, session).await);
        assert_eq!(services.pending_revocations.closes_len(), 0);
    }

    /// The node stops after the delete committed and before the close
    /// succeeded: the in-memory queue is lost. The first sweep after the
    /// restart still closes the session, because the delete recorded it.
    #[tokio::test]
    async fn a_session_whose_close_was_lost_in_a_restart_is_closed_by_the_first_sweep() {
        use sea_orm::ConnectionTrait;

        let db = migrated_db().await;
        let mut services = super::delivery::test_services(&db).await;
        let ticket_id = seed_ticket(&db, None, None).await;
        let session = bare_user_session(&db).await;
        open_under_ticket(&db, session, ticket_id).await.unwrap();

        db.execute_unprepared(
            "CREATE TRIGGER fail_close BEFORE UPDATE ON user_sessions \
             BEGIN SELECT RAISE(ABORT, 'close failed'); END",
        )
        .await
        .unwrap();
        services
            .delete_ticket_closing_sessions(ticket_id)
            .await
            .unwrap();
        assert!(!ended(&db, session).await);

        // The restart: the queue is empty and the ticket is gone.
        db.execute_unprepared("DROP TRIGGER fail_close")
            .await
            .unwrap();
        services.pending_revocations = Default::default();
        assert_eq!(services.pending_revocations.closes_len(), 0);

        services.retry_pending_revocations().await;

        assert!(ended(&db, session).await);
        assert!(
            PendingSessionClose::pending(&db).await.unwrap().is_empty(),
            "the record is cleared once the session is closed",
        );
    }

    /// A delete can name more open sessions than one statement can bind
    /// parameters for: the record is written in chunks, and marking an
    /// overlapping set again neither fails nor duplicates. 20 000 rows bind
    /// 40 000 parameters, above the bundled SQLite's limit of 32 766, so a
    /// single statement would fail here.
    #[tokio::test]
    async fn a_large_set_of_pending_closes_is_recorded_in_chunks() {
        let db = migrated_db().await;
        let ids: Vec<UserSessionId> = (0..20_000).map(|_| UserSessionId(Uuid::new_v4())).collect();

        PendingSessionClose::mark(&db, &ids).await.unwrap();
        assert_eq!(
            PendingSessionClose::pending(&db).await.unwrap().len(),
            20_000
        );

        PendingSessionClose::mark(&db, &ids[5_000..]).await.unwrap();
        assert_eq!(
            PendingSessionClose::pending(&db).await.unwrap().len(),
            20_000
        );
    }

    /// A session under a ticket that still exists is not touched by a sweep,
    /// and a ticket deleted with no failure leaves no record behind.
    #[tokio::test]
    async fn a_session_with_a_live_ticket_is_left_open_by_the_sweep() {
        let db = migrated_db().await;
        let services = super::delivery::test_services(&db).await;
        let live_ticket = seed_ticket(&db, None, None).await;
        let live = bare_user_session(&db).await;
        open_under_ticket(&db, live, live_ticket).await.unwrap();

        let gone_ticket = seed_ticket(&db, None, None).await;
        let gone = bare_user_session(&db).await;
        open_under_ticket(&db, gone, gone_ticket).await.unwrap();
        services
            .delete_ticket_closing_sessions(gone_ticket)
            .await
            .unwrap();
        assert!(ended(&db, gone).await);
        assert!(PendingSessionClose::pending(&db).await.unwrap().is_empty());

        services.retry_pending_revocations().await;

        assert!(!ended(&db, live).await);
        assert_eq!(target_session_rows(&db, live).await, 1);
    }

    /// The race itself: the open and the delete run together, started in both
    /// orders. Whatever the interleaving, a session that was opened must end
    /// up closed, and an open that lost must have been refused.
    ///
    /// Collecting the admitted sessions before the delete's transaction (the
    /// shape this replaced) fails this on SQLite, where every transaction
    /// holds the one connection: the delete collects, the open then commits
    /// its session, and the delete finds nothing to close. SQLite cannot show
    /// the row lock itself; that holds on PostgreSQL/MySQL by the same
    /// argument as `UserSession::lock_for_update`.
    #[tokio::test]
    async fn a_session_opened_while_its_ticket_is_deleted_is_closed_or_refused() {
        let db = migrated_db().await;
        let services = super::delivery::test_services(&db).await;

        for round in 0..20 {
            let ticket_id = seed_ticket(&db, None, None).await;
            let session = bare_user_session(&db).await;

            let (opened, deleted) = if round % 2 == 0 {
                tokio::join!(
                    open_under_ticket(&db, session, ticket_id),
                    services.delete_ticket_closing_sessions(ticket_id),
                )
            } else {
                let (deleted, opened) = tokio::join!(
                    services.delete_ticket_closing_sessions(ticket_id),
                    open_under_ticket(&db, session, ticket_id),
                );
                (opened, deleted)
            };

            deleted.unwrap();
            match opened {
                Ok(()) => assert!(
                    ended(&db, session).await,
                    "round {round}: a session opened under a deleted ticket is still open",
                ),
                Err(error) => {
                    assert!(
                        matches!(error, WarpgateError::InvalidTicket(_)),
                        "round {round}: {error:?}",
                    );
                    assert_eq!(target_session_rows(&db, session).await, 0);
                }
            }
        }
    }

    /// Gives the target a ticket was seeded on options that parse, which
    /// `resources::targets::delete` needs and `seed_ticket` leaves out.
    async fn give_the_ticket_target_options(db: &DatabaseConnection, ticket_id: Uuid) -> Uuid {
        use warpgate_common::{TargetHTTPOptions, TargetOptions, Tls};
        use warpgate_db_entities::Target;

        let ticket = Ticket::Entity::find_by_id(ticket_id)
            .one(db)
            .await
            .unwrap()
            .unwrap();
        let options = serde_json::to_value(TargetOptions::Http(TargetHTTPOptions {
            url: "http://target".into(),
            tls: Tls::default(),
            headers: Default::default(),
            external_host: None,
            public: false,
            unix_socket: None,
            signed_statement: false,
            single_websocket: false,
            path_allowlist: None,
            websocket_paths: None,
        }))
        .unwrap();
        Target::ActiveModel {
            id: Set(ticket.target_id),
            options: Set(options),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        ticket.target_id
    }

    /// The same race as above, with the target deleted instead of the ticket:
    /// deleting a target removes its tickets and closes the sessions they
    /// admitted, so a session opened under one of them must end up closed or
    /// have been refused. Like the test above, this shows both serial orders
    /// and the collect-before-delete shape on SQLite; the row lock itself is
    /// shown by the PostgreSQL/MySQL end-to-end test, `tests/test_ticket_row_lock.py`.
    #[tokio::test]
    async fn a_session_opened_while_its_target_is_deleted_is_closed_or_refused() {
        let db = migrated_db().await;
        let services = super::delivery::test_services(&db).await;

        for round in 0..20 {
            let ticket_id = seed_ticket(&db, None, None).await;
            let target_id = give_the_ticket_target_options(&db, ticket_id).await;
            let session = bare_user_session(&db).await;

            let delete_target = async {
                let admitted = crate::resources::targets::delete(&db, target_id)
                    .await
                    .unwrap();
                services.close_admitted_sessions(admitted).await.unwrap();
            };

            let opened = if round % 2 == 0 {
                let (opened, ()) =
                    tokio::join!(open_under_ticket(&db, session, ticket_id), delete_target,);
                opened
            } else {
                let ((), opened) =
                    tokio::join!(delete_target, open_under_ticket(&db, session, ticket_id),);
                opened
            };

            assert!(
                warpgate_db_entities::Target::Entity::find_by_id(target_id)
                    .one(&db)
                    .await
                    .unwrap()
                    .is_none(),
                "round {round}: the target is still there",
            );
            assert!(
                Ticket::Entity::find_by_id(ticket_id)
                    .one(&db)
                    .await
                    .unwrap()
                    .is_none(),
                "round {round}: the ticket is still there",
            );
            match opened {
                Ok(()) => assert!(
                    ended(&db, session).await,
                    "round {round}: a session opened under a deleted target's ticket is still open",
                ),
                Err(error) => {
                    assert!(
                        matches!(error, WarpgateError::InvalidTicket(_)),
                        "round {round}: {error:?}",
                    );
                    assert_eq!(target_session_rows(&db, session).await, 0);
                }
            }
        }
    }

    #[tokio::test]
    async fn a_session_is_not_opened_under_an_expired_ticket() {
        let db = migrated_db().await;
        let ticket_id = seed_ticket(
            &db,
            None,
            Some(OffsetDateTime::now_utc() - time::Duration::seconds(60)),
        )
        .await;
        let session = bare_user_session(&db).await;

        let opened = open_under_ticket(&db, session, ticket_id).await;
        assert!(
            matches!(opened, Err(WarpgateError::TicketExpired(id)) if id == ticket_id),
            "{opened:?}",
        );
        assert_eq!(target_session_rows(&db, session).await, 0);
    }

    #[tokio::test]
    async fn deleting_a_ticket_ends_only_the_sessions_it_opened() {
        let db = migrated_db().await;
        let services = super::delivery::test_services(&db).await;
        let ticket_id = seed_ticket(&db, None, None).await;
        let ticket = Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();

        let with_ticket = session_with_target_session(&db, ticket.target_id, Some(ticket_id)).await;
        let without = session_with_target_session(&db, ticket.target_id, None).await;

        services
            .delete_ticket_closing_sessions(ticket_id)
            .await
            .unwrap();

        assert!(ended(&db, with_ticket).await);
        assert!(!ended(&db, without).await);
        assert!(
            Ticket::Entity::find_by_id(ticket_id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_expired_ticket_ends_only_the_sessions_it_opened() {
        let db = migrated_db().await;
        let services = super::delivery::test_services(&db).await;
        let expired = seed_ticket(
            &db,
            None,
            Some(OffsetDateTime::now_utc() - time::Duration::seconds(60)),
        )
        .await;
        let current = seed_ticket(
            &db,
            None,
            Some(OffsetDateTime::now_utc() + time::Duration::hours(1)),
        )
        .await;
        let expired_target = Ticket::Entity::find_by_id(expired)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .target_id;
        let current_target = Ticket::Entity::find_by_id(current)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .target_id;

        let under_expired = session_with_target_session(&db, expired_target, Some(expired)).await;
        let under_current = session_with_target_session(&db, current_target, Some(current)).await;
        let without = session_with_target_session(&db, expired_target, None).await;

        services.close_sessions_of_expired_tickets().await.unwrap();

        assert!(ended(&db, under_expired).await);
        assert!(!ended(&db, under_current).await);
        assert!(!ended(&db, without).await);
    }
}
