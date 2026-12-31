//! A web terminal or desktop ends with the browser session it was opened from

use sea_orm::sea_query::Expr;
use sea_orm::{Database, PaginatorTrait};
use warpgate_common::TargetSessionId;
use warpgate_db_entities::UserSession::mark_ended_in_transaction;
use warpgate_db_entities::{HttpSession, begin_write};

use super::tests::{
    existing_user, file_db, hold_write_lock, release_write_lock, target, test_db, test_state,
};
use super::*;
use crate::approvals::tests::{audit_events, pending_row, status_of};
use crate::user_sessions::revoke;

/// Which way a session was closed, in order.
type Closes = Arc<std::sync::Mutex<Vec<&'static str>>>;

struct Recorder(Closes);

impl SessionHandle for Recorder {
    fn close(&mut self) {
        self.0.lock().unwrap().push("closed");
    }

    fn login_ended(&mut self) {
        self.0.lock().unwrap().push("login ended");
    }
}

struct Session {
    handle: Arc<Mutex<WarpgateServerHandle>>,
    id: UserSessionId,
    closes: Closes,
}

impl Session {
    fn closes(&self) -> Vec<&'static str> {
        self.closes.lock().unwrap().clone()
    }

    async fn of(handle: Arc<Mutex<WarpgateServerHandle>>, closes: Closes) -> Self {
        let id = handle.lock().await.user_session_id();
        Self { handle, id, closes }
    }

    /// Opens a target session under this one.
    async fn target_session(&self, user: &AuthStateUserInfo) -> TargetSessionId {
        let authorization =
            crate::TargetAuthorization::new(user.clone(), target(), Protocol::Ssh, None);
        let started = self
            .handle
            .lock()
            .await
            .start_target_session(authorization)
            .await
            .unwrap();
        started.started().id()
    }
}

fn recorder() -> (Closes, UserSessionStateInit) {
    let closes = Closes::default();
    let init = UserSessionStateInit {
        remote_address: None,
        handle: Box::new(Recorder(closes.clone())),
    };
    (closes, init)
}

async fn browser_session(state: &Arc<Mutex<State>>, user: &AuthStateUserInfo) -> Session {
    let (closes, init) = recorder();
    let handle = State::register_nonlocal_user_session(state, Protocol::Http, init)
        .await
        .unwrap();
    handle
        .lock()
        .await
        .set_user_info(user.clone())
        .await
        .unwrap();
    Session::of(handle, closes).await
}

async fn native_session(state: &Arc<Mutex<State>>, user: &AuthStateUserInfo) -> Session {
    let (closes, init) = recorder();
    let handle = State::register_node_local_user_session(state, Protocol::Ssh, init)
        .await
        .unwrap();
    handle
        .lock()
        .await
        .set_user_info(user.clone())
        .await
        .unwrap();
    Session::of(handle, closes).await
}

async fn open_terminal(
    state: &Arc<Mutex<State>>,
    opened_from: Option<UserSessionId>,
    user: &AuthStateUserInfo,
) -> Result<Session, WarpgateError> {
    let (closes, init) = recorder();
    let handle =
        State::register_web_client_session(state, opened_from, user.clone(), Protocol::Ssh, init)
            .await?;
    Ok(Session::of(handle, closes).await)
}

async fn terminal(
    state: &Arc<Mutex<State>>,
    opened_from: Option<UserSessionId>,
    user: &AuthStateUserInfo,
) -> Session {
    open_terminal(state, opened_from, user).await.unwrap()
}

async fn row(db: &DatabaseConnection, id: UserSessionId) -> UserSession::Model {
    UserSession::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
}

async fn is_open(db: &DatabaseConnection, id: UserSessionId) -> bool {
    row(db, id).await.ended.is_none()
}

async fn opened_from(db: &DatabaseConnection, id: UserSessionId) -> u64 {
    UserSession::Entity::find()
        .filter(UserSession::Column::OpenedFrom.eq(id))
        .count(db)
        .await
        .unwrap()
}

/// How often the end of a target session was logged.
fn logged_ends(id: TargetSessionId) -> usize {
    let id = id.0.to_string();
    audit_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|event| {
            event.get("_type").map(String::as_str) == Some("TargetSessionEnded1")
                && event.get("session_id") == Some(&id)
        })
        .count()
}

/// Waits until this node holds no session, live or recorded as opened from
/// another, and no row is left of those opened from `browser`.
async fn assert_nothing_left(
    db: &DatabaseConnection,
    state: &Arc<Mutex<State>>,
    browser: UserSessionId,
) {
    for _ in 0..250 {
        let gone = {
            let state = state.lock().await;
            state.user_sessions.is_empty() && state.opened_from.is_empty()
        };
        if gone && opened_from(db, browser).await == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("something is left of a refused session");
}

/// The end of a browser session ends what was opened from it, with the target
/// sessions and approval requests of those, each logged once. What was opened
/// from another sign-in goes on, and so does what has no browser session.
#[tokio::test]
async fn a_terminal_ends_with_its_browser_session() {
    use SessionApprovalRequest::ApprovalRequestStatus as Status;

    audit_events();
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await;
    let other_browser = browser_session(&state, &user).await;
    let ending = [
        terminal(&state, Some(browser.id), &user).await,
        terminal(&state, Some(browser.id), &user).await,
    ];
    let going_on = [
        terminal(&state, Some(other_browser.id), &user).await,
        terminal(&state, None, &user).await,
    ];
    let mut targets = vec![];
    for session in ending.iter().chain(&going_on) {
        targets.push(session.target_session(&user).await);
        pending_row(&db, session.id, "a-target").await;
    }
    assert_eq!(row(&db, ending[0].id).await.opened_from, Some(browser.id));
    assert_eq!(row(&db, going_on[1].id).await.opened_from, None);

    revoke(&db, browser.id).await.unwrap();
    // Nothing is ended or logged again.
    revoke(&db, browser.id).await.unwrap();

    for (session, target_session) in ending.iter().chain(&going_on).zip(targets) {
        let ends = ending.iter().any(|ending| ending.id == session.id);
        assert_eq!(is_open(&db, session.id).await, !ends);
        let target_row = TargetSession::Entity::find_by_id(target_session)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(target_row.ended.is_some(), ends);
        assert_eq!(logged_ends(target_session), usize::from(ends));
        let request = if ends {
            Status::Abandoned
        } else {
            Status::Pending
        };
        assert_eq!(status_of(&db, session.id, "a-target").await, request);
    }
}

/// The row tells a session that was closed, on its own or with its browser session, from
/// one that ended by itself. A close after the end changes nothing.
#[tokio::test]
async fn the_row_tells_a_close_from_an_end_by_itself() {
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await;
    let closed = terminal(&state, Some(browser.id), &user).await;
    let by_itself = terminal(&state, Some(browser.id), &user).await;
    let with_browser = terminal(&state, Some(browser.id), &user).await;

    revoke(&db, closed.id).await.unwrap();
    State::remove_session(&state, by_itself.id).await;
    revoke(&db, by_itself.id).await.unwrap();
    State::remove_session(&state, browser.id).await;

    let mut found = vec![];
    for id in [closed.id, by_itself.id, with_browser.id, browser.id] {
        assert!(!is_open(&db, id).await);
        found.push(row(&db, id).await.closed);
    }
    assert_eq!(found, [Some(true), None, Some(true), None]);
}

/// The end of a terminal ends neither its browser session nor another terminal.
#[tokio::test]
async fn a_browser_session_outlives_its_terminals() {
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await;
    let first = terminal(&state, Some(browser.id), &user).await;
    let second = terminal(&state, Some(browser.id), &user).await;

    revoke(&db, first.id).await.unwrap();
    let scope = SessionsFilter::Sessions {
        ids: vec![first.id],
    };
    State::close_local_sessions(&state, &scope).await;

    assert!(!is_open(&db, first.id).await);
    assert!(is_open(&db, browser.id).await);
    assert!(is_open(&db, second.id).await);
    assert_eq!(first.closes(), ["closed"]);
    assert!(browser.closes().is_empty());
    assert!(second.closes().is_empty());
}

/// The reaper ends the terminals that the end of their browser session did not
/// reach, and says which.
#[tokio::test]
async fn the_reaper_ends_terminals_left_by_an_ended_browser_session() {
    audit_events();
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await;
    let other_browser = browser_session(&state, &user).await;
    let left = terminal(&state, Some(browser.id), &user).await;
    let going_on = terminal(&state, Some(other_browser.id), &user).await;
    let target_session = left.target_session(&user).await;
    UserSession::Entity::update_many()
        .col_expr(
            UserSession::Column::Ended,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(UserSession::Column::Id.eq(browser.id))
        .exec(&db)
        .await
        .unwrap();

    let ended = crate::cluster::reap(&db).await.unwrap();

    assert_eq!(ended, [left.id]);
    assert!(!is_open(&db, left.id).await);
    assert!(is_open(&db, going_on.id).await);
    assert_eq!(logged_ends(target_session), 1);
}

/// A sign-out that commits before the terminal's row is written: the terminal
/// is refused.
#[tokio::test]
async fn a_sign_out_before_the_insert_refuses_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let db = file_db(&dir).await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await.id;

    let signing_out = begin_write(&db).await.unwrap();
    let ended = mark_ended_in_transaction(&signing_out, browser, true)
        .await
        .unwrap();
    assert!(ended.opened.is_empty());
    let opening = tokio::spawn({
        let (state, user) = (state.clone(), user.clone());
        async move { open_terminal(&state, Some(browser), &user).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!opening.is_finished(), "did not wait for the sign-out");
    signing_out.commit().await.unwrap();

    let result = opening.await.unwrap().map(|session| session.id);
    assert!(
        matches!(result, Err(WarpgateError::UserSessionEnded)),
        "{result:?}"
    );
    assert_nothing_left(&db, &state, browser).await;

    // A browser session whose row is gone counts as ended.
    let unknown = Some(UserSessionId(Uuid::new_v4()));
    let result = open_terminal(&state, unknown, &user).await.map(|s| s.id);
    assert!(
        matches!(result, Err(WarpgateError::UserSessionEnded)),
        "{result:?}"
    );
}

/// A sign-out after the terminal's row is written and before this node knows
/// the session: the notice of it finds nothing, and the terminal is refused.
#[tokio::test]
async fn a_sign_out_between_insert_and_install_refuses_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let db = file_db(&dir).await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await.id;

    // The insert waits for the write lock, then the install for the state.
    let writes = hold_write_lock(&db).await;
    let opening = tokio::spawn({
        let (state, user) = (state.clone(), user.clone());
        async move { open_terminal(&state, Some(browser), &user).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let installs = state.lock().await;
    release_write_lock(writes).await;
    for _ in 0..250 {
        if opened_from(&db, browser).await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(opened_from(&db, browser).await, 1);
    revoke(&db, browser).await.unwrap();
    assert!(!opening.is_finished());
    drop(installs);

    let result = opening.await.unwrap().map(|session| session.id);
    assert!(
        matches!(result, Err(WarpgateError::UserSessionEnded)),
        "{result:?}"
    );
    assert_nothing_left(&db, &state, browser).await;
}

/// A user who was deleted or renamed since the browser session signed in opens
/// no terminal.
#[tokio::test]
async fn a_user_no_longer_admitted_opens_no_terminal() {
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await.id;
    let deleted = AuthStateUserInfo {
        id: UserId(Uuid::new_v4()),
        ..user.clone()
    };
    let renamed = AuthStateUserInfo {
        username: "name-at-sign-in".into(),
        ..user
    };

    for user in [deleted, renamed] {
        let result = open_terminal(&state, Some(browser), &user).await;
        let result = result.map(|session| session.id);
        assert!(
            matches!(result, Err(WarpgateError::UserNoLongerAdmitted)),
            "{result:?}"
        );
        assert_nothing_left(&db, &state, browser).await;
    }
    assert!(is_open(&db, browser).await);
}

/// The notice of a close names the browser session only, which may be known to
/// another node alone. It closes the terminals opened from it, and is passed on
/// to those who watch them. No other session closes.
#[tokio::test]
async fn a_notice_of_the_browser_session_closes_its_terminals() {
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await.id;
    let other_browser = browser_session(&state, &user).await;
    let ending = terminal(&state, Some(browser), &user).await;
    let going_on = [
        terminal(&state, Some(other_browser.id), &user).await,
        terminal(&state, None, &user).await,
        native_session(&state, &user).await,
    ];
    let mut watch = state.lock().await.watch_closes();

    let scope = SessionsFilter::Sessions { ids: vec![browser] };
    let busy = State::close_local_sessions(&state, &scope).await;

    assert!(busy.is_empty());
    assert_eq!(ending.closes(), ["login ended"]);
    for session in going_on.iter().chain([&other_browser]) {
        assert!(session.closes().is_empty());
    }
    tokio::time::timeout(Duration::from_secs(5), watch.closed(&[ending.id], None))
        .await
        .expect("a watcher of the terminal is not told");
}

/// A terminal that is busy when its browser session closes is waited for, and
/// reported if it stays busy.
#[tokio::test]
async fn a_busy_terminal_is_reported_when_its_browser_session_closes() {
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await.id;
    let ending = terminal(&state, Some(browser), &user).await;
    let session_state = ending.handle.lock().await.user_session_state().clone();
    let guard = session_state.lock().await;
    tokio::time::pause();

    let scope = SessionsFilter::Sessions { ids: vec![browser] };
    let busy = State::close_local_sessions(&state, &scope).await;

    assert_eq!(busy, [ending.id]);
    assert!(ending.closes().is_empty());
    drop(guard);
}

/// A terminal is told that its sign-in ended also when all of the user's
/// sessions are closed, or everybody's.
#[tokio::test]
async fn closing_the_user_or_everybody_ends_the_sign_in() {
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await.id;
    let session = terminal(&state, Some(browser), &user).await;

    for scope in [
        SessionsFilter::User { user_id: user.id },
        SessionsFilter::All,
    ] {
        State::close_local_sessions(&state, &scope).await;
    }

    assert_eq!(session.closes(), ["login ended", "login ended"]);
}

/// A node that was not told of the sign-out closes the terminal by its row.
#[tokio::test]
async fn a_missed_notice_is_made_up_from_the_terminal_s_row() {
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await.id;
    let other_browser = browser_session(&state, &user).await.id;
    let ending = terminal(&state, Some(browser), &user).await;
    let going_on = terminal(&state, Some(other_browser), &user).await;

    revoke(&db, browser).await.unwrap();
    let closed = State::close_local_sessions_ended_in_db(&state)
        .await
        .unwrap();

    assert_eq!(closed, [ending.id]);
    assert_eq!(ending.closes(), ["closed"]);
    assert!(going_on.closes().is_empty());
}

/// The state forgets where a terminal was opened from when the terminal is gone,
/// whether it was a session yet or not.
#[tokio::test]
async fn the_state_forgets_terminals_that_are_gone() {
    let db = test_db().await;
    let state = test_state(&db);
    let user = existing_user(&db).await;
    let browser = browser_session(&state, &user).await.id;
    let provisional = terminal(&state, Some(browser), &user).await;
    let confirmed = terminal(&state, Some(browser), &user).await;
    confirmed.handle.lock().await.confirm();
    assert_eq!(state.lock().await.opened_from.len(), 2);

    let confirmed_id = confirmed.id;
    drop((provisional, confirmed));

    for _ in 0..250 {
        if opened_from(&db, browser).await == 1 && !is_open(&db, confirmed_id).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(opened_from(&db, browser).await, 1);
    assert!(!is_open(&db, confirmed_id).await);
    assert!(state.lock().await.opened_from.is_empty());
}

/// What SQLite cannot show, as it has one writer at a time. Run it on an empty
/// PostgreSQL and an empty MySQL database.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a server: set WARPGATE_TEST_DATABASE_URL, enable the feature postgres or mysql"]
async fn terminals_end_with_their_browser_session_on_a_database_server() {
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    set_config_migration_values(ConfigMigrationValues::default());
    let url = std::env::var("WARPGATE_TEST_DATABASE_URL").unwrap();
    let db = Database::connect(url).await.unwrap();
    warpgate_db_migrations::migrate_database(&db).await.unwrap();
    let state = test_state(&db);
    let user = existing_user(&db).await;

    // A transaction that has read something before the terminal is opened, as
    // the removal of a stored browser session does, ends the terminal too.
    let browser = browser_session(&state, &user).await.id;
    let signing_out = begin_write(&db).await.unwrap();
    HttpSession::Entity::find()
        .count(&signing_out)
        .await
        .unwrap();
    let session = terminal(&state, Some(browser), &user).await;
    let target_session = session.target_session(&user).await;
    let ended = mark_ended_in_transaction(&signing_out, browser, true)
        .await
        .unwrap();
    signing_out.commit().await.unwrap();
    assert_eq!(ended.opened.len(), 1, "the new terminal was not seen");
    let targets: Vec<_> = ended.opened[0].children.iter().map(|row| row.id).collect();
    assert_eq!(targets, [target_session]);
    assert!(!is_open(&db, session.id).await);

    // A terminal waits for a sign-out under way, and is refused then.
    let browser = browser_session(&state, &user).await.id;
    let signing_out = begin_write(&db).await.unwrap();
    let ended = mark_ended_in_transaction(&signing_out, browser, true)
        .await
        .unwrap();
    assert!(ended.opened.is_empty());
    let opening = tokio::spawn({
        let (state, user) = (state.clone(), user.clone());
        async move { open_terminal(&state, Some(browser), &user).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let waited = !opening.is_finished();
    signing_out.commit().await.unwrap();
    let result = opening.await.unwrap().map(|session| session.id);
    assert!(
        matches!(result, Err(WarpgateError::UserSessionEnded)),
        "{result:?}"
    );
    assert!(waited, "did not wait for the sign-out");
    assert_eq!(opened_from(&db, browser).await, 0);

    // Sign-outs side by side do not fail each other.
    for _ in 0..20 {
        let mut browsers = vec![];
        let mut terminals = vec![];
        for _ in 0..8 {
            let browser = browser_session(&state, &user).await.id;
            terminals.push(terminal(&state, Some(browser), &user).await);
            browsers.push(browser);
        }
        for result in join_all(browsers.iter().map(|id| revoke(&db, *id))).await {
            result.unwrap();
        }
        for terminal in terminals {
            assert!(!is_open(&db, terminal.id).await);
        }
    }

    // The reaper's query.
    let browser = browser_session(&state, &user).await.id;
    let left = terminal(&state, Some(browser), &user).await;
    UserSession::Entity::update_many()
        .col_expr(
            UserSession::Column::Ended,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(UserSession::Column::Id.eq(browser))
        .exec(&db)
        .await
        .unwrap();
    assert_eq!(crate::cluster::reap(&db).await.unwrap(), [left.id]);
}
