//! What a browser's WebSocket gets when its web client session ends, and what the
//! session does when a WebSocket does. On a paused clock, with a browser in memory.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::SystemTime;

use futures::channel::mpsc;
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, Database, DatabaseConnection};
use uuid::Uuid;
use warpgate_common::{NodeId, PostQuantumPolicy};
use warpgate_core::rate_limiting::RateLimiterRegistry;
use warpgate_core::{CachedParameter, SessionsFilter};
use warpgate_db_entities::User;
use warpgate_db_migrations::migrate_database;

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Sent {
    Phase(SessionPhase),
    Output(usize),
}

impl From<SessionPhase> for Sent {
    fn from(phase: SessionPhase) -> Self {
        Self::Phase(phase)
    }
}

impl Sheddable for Sent {
    fn is_droppable(&self) -> bool {
        false
    }
}

struct Terminal(WebSession<Sent>);

impl Deref for Terminal {
    type Target = WebSession<Sent>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ManagedSession for Terminal {
    fn id(&self) -> UserSessionId {
        self.0.id()
    }

    fn user_id(&self) -> UserId {
        self.0.user_id()
    }

    fn on_removed(&self) {
        self.0.abort();
    }
}

/// The server's half of a WebSocket.
struct Socket {
    from_browser: mpsc::UnboundedReceiver<Message>,
    to_browser: mpsc::Sender<Message>,
}

impl Stream for Socket {
    type Item = Result<Message, mpsc::SendError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.from_browser.poll_next_unpin(cx).map(|m| m.map(Ok))
    }
}

impl Sink<Message> for Socket {
    type Error = mpsc::SendError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.to_browser.poll_ready_unpin(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        self.to_browser.start_send_unpin(item)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.to_browser.poll_flush_unpin(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.to_browser.poll_close_unpin(cx)
    }
}

struct Browser {
    input: mpsc::UnboundedSender<Message>,
    output: mpsc::Receiver<Message>,
    /// What the session was given of the input.
    taken: Arc<std::sync::Mutex<Vec<String>>>,
    stream: JoinHandle<()>,
}

impl Browser {
    fn types(&self, text: &str) {
        self.input
            .unbounded_send(Message::Text(text.into()))
            .unwrap();
    }

    fn taken(&self) -> Vec<String> {
        self.taken.lock().unwrap().clone()
    }

    async fn next(&mut self) -> Option<String> {
        self.output.next().await.map(|message| match message {
            Message::Text(text) => text,
            other => format!("{other:?}"),
        })
    }

    /// Everything up to the end of the WebSocket.
    async fn rest(&mut self) -> Vec<String> {
        let mut rest = vec![];
        while let Some(message) = self.next().await {
            rest.push(message);
        }
        rest
    }
}

struct Rig {
    state: Arc<Mutex<State>>,
    browser_session: UserSessionId,
    /// Kept: dropping it ends the browser session.
    _browser_handle: Arc<Mutex<WarpgateServerHandle>>,
    terminal: Arc<Terminal>,
    registry: ClientManager<Terminal>,
}

async fn test_db() -> DatabaseConnection {
    warpgate_db_entities::Parameters::set_config_migration_values(Default::default());
    let db = Database::connect("sqlite::memory:").await.unwrap();
    migrate_database(&db).await.unwrap();
    db
}

/// A connected terminal opened from a browser session. The clock is paused from here on.
async fn rig() -> Rig {
    rig_with(true).await
}

/// The same, opened with an API token unless `from_browser`.
async fn rig_with(from_browser: bool) -> Rig {
    let db = test_db().await;
    let user = AuthStateUserInfo {
        id: UserId(Uuid::new_v4()),
        username: "alice".into(),
    };
    User::ActiveModel {
        id: Set(user.id),
        username: Set(user.username.clone()),
        description: Set(String::new()),
        credential_policy: Set(serde_json::Value::Null),
        allowed_ip_ranges: Set(serde_json::Value::Null),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let state = State::new(
        &db,
        &Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone()))),
        NodeId(Uuid::new_v4()),
        Arc::new(CachedParameter::new(db.clone(), |_| {
            Box::pin(async { Ok(PostQuantumPolicy::default()) })
        })),
    );
    let init = |end: &SessionEnd| UserSessionStateInit {
        remote_address: None,
        handle: Box::new(WebSessionHandle(end.clone())),
    };
    let browser_handle =
        State::register_nonlocal_user_session(&state, Protocol::Http, init(&SessionEnd::default()))
            .await
            .unwrap();
    let browser_session = browser_handle.lock().await.user_session_id();

    let opened_from = from_browser.then_some(browser_session);
    let end = SessionEnd::new(opened_from);
    let server_handle = State::register_web_client_session(
        &state,
        opened_from,
        user.clone(),
        Protocol::Ssh,
        init(&end),
    )
    .await
    .unwrap();
    let id = server_handle.lock().await.user_session_id();
    let terminal = Arc::new(Terminal(WebSession::new(
        id,
        user.id,
        "host".into(),
        TargetKind::Ssh,
        server_handle,
        end,
        16,
        16,
    )));
    let registry = ClientManager::new();
    registry.try_insert(terminal.clone(), 1).await.unwrap();
    terminal.set_phase(LiveSessionPhase::Connected).await;
    tokio::time::pause();
    Rig {
        state,
        browser_session,
        _browser_handle: browser_handle,
        terminal,
        registry,
    }
}

impl Rig {
    /// Opens a WebSocket to the terminal. `room` is how many messages wait for a
    /// browser that takes none.
    fn open(&self, room: usize, session_ends_at: Option<SystemTime>) -> Browser {
        let (input, from_browser) = mpsc::unbounded();
        let (to_browser, output) = mpsc::channel(room);
        let taken = Arc::new(std::sync::Mutex::new(vec![]));
        let (terminal, registry) = (self.terminal.clone(), self.registry.clone());
        let given = taken.clone();
        let stream = tokio::spawn(async move {
            run_stream_loop(
                &terminal,
                registry,
                Socket {
                    from_browser,
                    to_browser,
                },
                warpgate_common_http::session_ended_at(session_ends_at),
                |sent| {
                    Message::Text(match sent {
                        Sent::Phase(phase) => serde_json::to_string(phase).unwrap(),
                        Sent::Output(n) => n.to_string(),
                    })
                },
                |text| {
                    given.lock().unwrap().push(text);
                    std::future::ready(())
                },
            )
            .await;
        });
        Browser {
            input,
            output,
            taken,
            stream,
        }
    }

    async fn connected(&self) -> Browser {
        let mut browser = self.open(16, None);
        assert_eq!(browser.next().await.as_deref(), Some(CONNECTED));
        browser
    }

    /// Whether the session is still there after the grace period, and a second.
    async fn is_kept(&self) -> bool {
        tokio::time::sleep(DISCONNECT_GRACE + Duration::from_secs(1)).await;
        self.registry
            .sessions
            .lock()
            .await
            .contains_key(&self.terminal.id())
    }

    async fn end_login(&self) {
        let ids = vec![self.browser_session];
        let busy =
            State::close_local_sessions(&self.state, &SessionsFilter::Sessions { ids }).await;
        assert!(busy.is_empty());
    }
}

const CONNECTED: &str = r#"{"phase":"connected"}"#;
const LOGIN_ENDED: &str = r#"{"phase":"closed","reason":"login_ended","message":null}"#;
const DISCONNECTED: &str = r#"{"phase":"closed","reason":"disconnected","message":null}"#;
const CLOSE_FRAME: &str = "Close(None)";

/// The browser session ends while the target takes its time to hang up. What the user
/// types from then on is not taken, and within a second the page is told why and the
/// WebSocket is closed.
#[tokio::test]
async fn after_the_sign_in_ended_no_input_is_taken_and_the_page_is_told_why() {
    let rig = rig().await;
    let mut browser = rig.connected().await;
    browser.types("before");
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(browser.taken(), ["before"]);

    let asked = Instant::now();
    rig.end_login().await;
    browser.types("after");

    assert_eq!(browser.rest().await, [LOGIN_ENDED, CLOSE_FRAME]);
    assert!(asked.elapsed() <= CLOSE_LIMIT + Duration::from_millis(10));
    assert_eq!(browser.taken(), ["before"]);
}

/// A session that is closed within the second closes its WebSocket right then.
#[tokio::test]
async fn the_page_is_told_as_soon_as_the_session_is_closed() {
    let rig = rig().await;
    let mut browser = rig.connected().await;
    let asked = Instant::now();
    rig.end_login().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    rig.terminal.end(rig.terminal.end.reason(), None).await;

    assert_eq!(browser.rest().await, [LOGIN_ENDED, CLOSE_FRAME]);
    assert!(asked.elapsed() < Duration::from_millis(300));
}

/// Closing the terminal itself is not the end of the sign-in.
#[tokio::test]
async fn a_closed_terminal_is_disconnected() {
    let rig = rig().await;
    let mut browser = rig.connected().await;
    let ids = vec![rig.terminal.id()];
    State::close_local_sessions(&rig.state, &SessionsFilter::Sessions { ids }).await;

    assert_eq!(browser.rest().await, [DISCONNECTED, CLOSE_FRAME]);
}

/// At the fixed end of the browser session the terminal ends too, for the same reason.
#[tokio::test]
async fn at_the_fixed_end_of_the_browser_session_the_page_is_told_why() {
    let rig = rig().await;
    let mut browser = rig.open(16, Some(SystemTime::now() + Duration::from_secs(5)));
    assert_eq!(browser.next().await.as_deref(), Some(CONNECTED));
    assert!(!rig.terminal.cancellation().is_cancelled());

    assert_eq!(browser.rest().await, [LOGIN_ENDED, CLOSE_FRAME]);
    assert!(rig.terminal.cancellation().is_cancelled());
}

/// A browser that takes nothing does not hold up the close.
#[tokio::test]
async fn a_browser_that_takes_nothing_does_not_delay_the_close() {
    let rig = rig().await;
    let browser = rig.open(0, None);
    for n in 0..5 {
        rig.terminal.push(Sent::Output(n)).await;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    rig.end_login().await;

    tokio::time::timeout(Duration::from_secs(2), browser.stream)
        .await
        .expect("closed in time")
        .unwrap();
}

/// Nor does one whose WebSocket opens when the session has just closed.
#[tokio::test]
async fn a_browser_that_takes_nothing_from_a_closed_session_is_closed_in_time() {
    let rig = rig().await;
    rig.end_login().await;
    rig.terminal.end(rig.terminal.end.reason(), None).await;
    let browser = rig.open(0, None);

    tokio::time::timeout(Duration::from_secs(2), browser.stream)
        .await
        .expect("closed in time")
        .unwrap();
}

/// A session that ends by itself, as after `exit`, first passes on all of its output,
/// also to a browser that needs longer than a second for it.
#[tokio::test]
async fn a_slow_browser_gets_all_output_of_a_session_that_ended_by_itself() {
    let rig = rig().await;
    let mut browser = rig.open(0, None);
    for n in 0..5 {
        rig.terminal.push(Sent::Output(n)).await;
    }
    // The WebSocket is now in the middle of these.
    tokio::time::sleep(Duration::from_millis(10)).await;
    rig.terminal.push(Sent::Output(5)).await;
    rig.terminal.end(CloseReason::Disconnected, None).await;
    // As `run_web_client_lifecycle` does next.
    rig.registry.remove_session(rig.terminal.id()).await;

    let mut got = vec![];
    while let Some(message) = browser.next().await {
        got.push(message);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(
        got,
        [
            CONNECTED,
            "0",
            "1",
            "2",
            "3",
            "4",
            "5",
            DISCONNECTED,
            CLOSE_FRAME
        ]
    );
}

/// Two WebSockets share the output, but both are told of the end.
#[tokio::test]
async fn every_attached_page_is_told_of_the_end() {
    let rig = rig().await;
    let mut first = rig.connected().await;
    let mut second = rig.open(16, None);
    tokio::time::sleep(Duration::from_millis(10)).await;
    rig.end_login().await;
    rig.terminal.end(rig.terminal.end.reason(), None).await;

    assert_eq!(first.rest().await, [LOGIN_ENDED, CLOSE_FRAME]);
    assert_eq!(second.rest().await, [LOGIN_ENDED, CLOSE_FRAME]);
}

/// After a short network cut the browser is back before the server has noticed that the
/// first WebSocket is gone. The terminal goes on until the last one has left.
#[tokio::test]
async fn a_terminal_is_kept_while_any_page_is_attached() {
    let rig = rig().await;
    let first = rig.connected().await;
    let second = rig.open(16, None);
    tokio::time::sleep(Duration::from_millis(10)).await;

    drop(first.input);
    first.stream.await.unwrap();
    assert!(rig.is_kept().await);

    drop(second.input);
    second.stream.await.unwrap();
    assert!(!rig.is_kept().await);
    assert!(rig.terminal.cancellation().is_cancelled());
}

/// A page that comes back in time finds its terminal, and the time starts anew when it
/// leaves again.
#[tokio::test]
async fn attaching_again_stops_the_timer() {
    let rig = rig().await;
    rig.terminal
        .start_disconnect_timer(rig.registry.clone())
        .await;
    tokio::time::sleep(DISCONNECT_GRACE / 2).await;
    let page = rig.connected().await;
    assert!(rig.is_kept().await);

    drop(page.input);
    page.stream.await.unwrap();
    tokio::time::sleep(DISCONNECT_GRACE / 2).await;
    let page = rig.open(16, None);
    assert!(rig.is_kept().await);

    drop(page.input);
    page.stream.await.unwrap();
    assert!(!rig.is_kept().await);
}

/// A terminal opened with an API token belongs to no sign-in. When that of an attached page
/// ends, the page is told and its WebSocket closed; the terminal goes on, with its output
/// for the others.
#[tokio::test]
async fn only_the_page_ends_with_a_sign_in_the_terminal_was_not_opened_from() {
    let rig = rig_with(false).await;
    let mut page = rig.open(16, Some(SystemTime::now() + Duration::from_secs(5)));
    assert_eq!(page.next().await.as_deref(), Some(CONNECTED));
    let mut other = rig.open(16, None);

    assert_eq!(page.rest().await, [LOGIN_ENDED, CLOSE_FRAME]);
    page.stream.await.unwrap();
    assert!(!rig.terminal.cancellation().is_cancelled());
    rig.terminal.push(Sent::Output(7)).await;
    assert_eq!(other.next().await.as_deref(), Some("7"));
    assert!(rig.is_kept().await);
}
