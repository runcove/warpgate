//! Session-level tests for required recordings: with unrecorded sessions
//! refused, a session whose recording cannot start or be written is closed and
//! nothing unrecorded reaches the target. Ported from cove's SSH session tests.

use std::path::PathBuf;

use sea_orm::{ActiveModelTrait, DatabaseConnection, IntoActiveModel, Set};
use warpgate_common::{
    GlobalParams, PostQuantumPolicy, Protocol, SSHTargetAuth, SshCryptoLevel, Target, TargetId,
    UserId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_core::cluster::Cluster;
use warpgate_core::login_protection::LoginProtectionService;
use warpgate_core::rate_limiting::RateLimiterRegistry;
use warpgate_core::recordings::test_support::{
    fail_open_recording_files, failed_recording_lines, log_events,
};
use warpgate_core::recordings::{TerminalRecordingItem, TerminalRecordingStreamId};
use warpgate_core::{
    ApprovalRequestSink, AuthStateStore, CachedParameter, DatabaseConfigProvider,
    SecretBackendRegistry, SessionHandle, State, UserSessionStateInit,
};
use warpgate_db_entities::Parameters::{
    ConfigMigrationValues, RecordingsDiskConfig, RecordingsStorageConfig,
    set_config_migration_values,
};
use warpgate_db_migrations::migrate_database;

use super::*;
use crate::connection_memory::{CONNECTION_COST, MENU_COST};

struct NoopHandle;

impl SessionHandle for NoopHandle {
    fn close(&mut self) {}
}

/// What the session sends towards the target, seen in place of the client task
type Sent = UnboundedReceiver<(RCCommand, Option<RCCommandReply>)>;

struct Harness {
    session: ServerSession,
    sent: Sent,
    root: PathBuf,
    _dir: tempfile::TempDir,
}

#[derive(Clone, Copy)]
enum Root {
    /// The recordings root is a directory: recordings start and can be written
    Usable,
    /// The recordings root is a regular file: no recording can start
    Broken,
}

pub(super) async fn services(db: &DatabaseConnection, params: GlobalParams) -> Services {
    let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
    let cluster = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
    let post_quantum_policy = Arc::new(CachedParameter::new(db.clone(), |_| {
        Box::pin(async { Ok(PostQuantumPolicy::default()) })
    }));
    Services {
        db: db.clone(),
        recordings: Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id)),
        config: Arc::new(Mutex::new(WarpgateConfig {
            store: WarpgateConfigStore::default(),
        })),
        state: State::new(
            db,
            &rate_limiter_registry,
            cluster.node_id,
            post_quantum_policy.clone(),
        ),
        cluster: cluster.clone(),
        rate_limiter_registry,
        config_provider: Arc::new(
            DatabaseConfigProvider::new(db, post_quantum_policy.clone()).into(),
        ),
        auth_state_store: Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
            db: db.clone(),
            cluster,
        }))),
        admin_token: Arc::new(None),
        login_protection: Arc::new(LoginProtectionService::new(db.clone()).await.unwrap()),
        global_params: Arc::new(params),
        listener_status: Default::default(),
        secret_backends: Arc::new(SecretBackendRegistry::new(db.clone())),
        post_quantum_policy,
        pending_closes: Default::default(),
        live_streams: Default::default(),
        viewer_slots: Default::default(),
        target_refusals: Default::default(),
    }
}

pub(super) async fn set_recordings_enabled(db: &DatabaseConnection, enable: bool) {
    let mut parameters = Parameters::Entity::get(db)
        .await
        .unwrap()
        .into_active_model();
    parameters.recordings_enable = Set(enable);
    parameters.recordings_storage = Set(serde_json::to_string(&RecordingsStorageConfig::Disk(
        RecordingsDiskConfig {
            path: "recordings".into(),
        },
    ))
    .unwrap());
    parameters.update(db).await.unwrap();
}

/// A signed-in session with recording on (or off), before any target is
/// selected. Commands meant for the target land in `sent`.
async fn harness(refuse: bool, enable: bool, root: Root) -> Harness {
    // Before any event of the session: a callsite first reached with no
    // subscriber is never seen by one installed later.
    log_events();
    let dir = tempfile::tempdir().unwrap();
    let recordings = dir.path().join("recordings");
    match root {
        Root::Usable => std::fs::create_dir_all(&recordings).unwrap(),
        Root::Broken => std::fs::write(&recordings, "not a directory").unwrap(),
    }
    let params = GlobalParams::new(dir.path().join("warpgate.yaml"), false)
        .unwrap()
        .with_refuse_unrecorded_sessions(refuse);

    set_config_migration_values(ConfigMigrationValues::default());
    let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
    migrate_database(&db).await.unwrap();
    set_recordings_enabled(&db, enable).await;
    let user_info = AuthStateUserInfo {
        id: UserId(Uuid::new_v4()),
        username: "signed-in".into(),
    };
    // Starting a target session requires the user to exist. Some tests store
    // an `alice` of their own, so the row has another name.
    warpgate_db_entities::User::ActiveModel {
        id: Set(user_info.id),
        username: Set(user_info.username.clone()),
        description: Set(String::new()),
        credential_policy: Set(serde_json::json!({})),
        allowed_ip_ranges: Set(serde_json::Value::Null),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    let services = services(&db, params).await;

    let remote_address = SocketAddr::new("10.1.2.3".parse().unwrap(), 22);
    let server_handle = State::register_node_local_user_session(
        &services.state,
        crate::PROTOCOL_NAME,
        UserSessionStateInit {
            remote_address: Some(remote_address),
            handle: Box::new(NoopHandle),
        },
    )
    .await
    .unwrap();
    let id = server_handle.lock().await.user_session_id();

    let rc_handles = RemoteClient::create(id, services.clone()).unwrap();
    let (rc_tx, sent) = tokio::sync::mpsc::unbounded_channel();
    let (hub, event_sender) = EventHub::setup(EVENT_QUEUE_CAPACITY);
    let control_events = hub
        .subscribe(|e| !matches!(e, Event::ConsoleInput(_) | Event::Client(_)))
        .await;
    let target_events = hub.subscribe(|e| matches!(e, Event::Client(_))).await;
    let channel_writer = ChannelWriter::new();
    let intake = EventIntake::new(control_events, target_events, channel_writer.data_slots());
    let protocol_task = AbortOnDropHandle::new(tokio::spawn(std::future::pending::<Result<()>>()));
    let session = ServerSession {
        id,
        user_info: Some(user_info),
        authorized_identity: None,
        authentication_type: None,
        target_env: None,
        session_handle: None,
        channels: ChannelRegistry::new(),
        channel_inputs: ChannelInputs::default(),
        deferred_server_events: vec![],
        rc_tx,
        rc_abort_tx: rc_handles.abort_tx,
        rc_state: RCState::NotInitialized,
        remote_address,
        services: services.clone(),
        server_handle,
        target: TargetSelection::None,
        menu: None,
        menu_frames: places_for_frames(),
        target_session: TargetSessionState::Awaiting {
            recordings: vec![],
            direct_opens: vec![],
        },
        hub,
        event_sender,
        intake,
        service_output: ServiceOutput::new(),
        channel_writer,
        auth_state: None,
        disconnect_token: CancellationToken::new(),
        step_up: StepUpTracker::default(),
        disconnect_description: String::new(),
        keyboard_interactive_state: None,
        cached_successful_ticket_auth: None,
        allowed_auth_methods: get_allowed_auth_methods(&services).await.unwrap(),
        host_key_trust_prompt_active: Arc::new(AtomicBool::new(false)),
        no_room: false,
        recording_refused: false,
        probe: ProbeState::NoAttempt,
        probe_before_attempt: ProbeState::NoAttempt,
        pre_auth: PreAuth::for_test(),
        protocol_task: Some(protocol_task),
        web_auth_waits_used: 0,
        uncounted_approval_told: None,
    };
    Harness {
        session,
        sent,
        root: recordings,
        _dir: dir,
    }
}

fn server_channel(n: u32) -> ServerChannelId {
    use russh::keys::ssh_encoding::{Decode, Decoder};
    ServerChannelId(ChannelId::decode(&mut Decoder::new(&n.to_be_bytes()[..]).unwrap()).unwrap())
}

impl Harness {
    /// Starts the target session as the server does on selection: the
    /// handle registers it and the session stamps it. Recordings parked
    /// before now start here.
    async fn admit(&self) -> AdmittedTarget<TargetSSHOptions> {
        self.admit_with_env(None).await
    }

    async fn admit_with_env(
        &self,
        env: Option<HashMap<String, String>>,
    ) -> AdmittedTarget<TargetSSHOptions> {
        let target = Target {
            id: TargetId(Uuid::new_v4()),
            name: "box".into(),
            description: String::new(),
            allow_roles: vec![],
            options: TargetOptions::Ssh(TargetSSHOptions {
                host: "target.invalid".into(),
                port: 22,
                username: "alice".into(),
                crypto_level: SshCryptoLevel::default(),
                auth: SSHTargetAuth::PublicKey(Default::default()),
                jump_host: None,
                env,
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
            provider: None,
        };
        // Stored too: the dial resolves the target's chain from the database.
        warpgate_db_entities::Target::ActiveModel {
            id: Set(target.id),
            name: Set(target.name.clone()),
            description: Set(String::new()),
            kind: Set((&target.options).into()),
            options: Set(serde_json::to_value(&target.options).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(&self.session.services.db)
        .await
        .unwrap();
        let user = self.session.user_info.clone().unwrap();
        let authorization = TargetAuthorization::new(user, target, Protocol::Ssh, None)
            .narrow::<TargetSSHOptions>()
            .unwrap();
        let started = self
            .session
            .server_handle
            .lock()
            .await
            .start_target_session(authorization)
            .await
            .unwrap();
        let TargetSessionStart::Started(admitted) = started else {
            panic!("no approval is required");
        };
        admitted
    }

    /// Connected to the target, with its target session stamped.
    async fn connect(&mut self) {
        self.connect_with_env(None).await;
    }

    async fn connect_with_env(&mut self, env: Option<HashMap<String, String>>) {
        let admitted = self.admit_with_env(env).await;
        self.session.stamp_approved_target(admitted).await.unwrap();
        self.session.rc_state = RCState::Connected;
        self.session.target = TargetSelection::Connected;
    }

    /// A session channel the client opened.
    fn open_session_channel(&mut self, n: u32) -> (ServerChannelId, Uuid) {
        let id = server_channel(n);
        (id, self.session.channels.insert_open_session(id))
    }

    /// Everything sent so far, without waiting.
    fn drain(&mut self) -> Vec<RCCommand> {
        let mut out = vec![];
        while let Ok((command, _)) = self.sent.try_recv() {
            out.push(command);
        }
        out
    }

    fn closed(&self) -> bool {
        self.session.protocol_task.is_none()
    }

    fn assert_refused(&self, sent: &[RCCommand]) {
        assert!(
            !sent.iter().any(reaches_target),
            "sent to the target: {sent:?}"
        );
        assert!(self.session.recording_refused);
        assert!(self.closed(), "the connection is closed");
        self.assert_told(NOT_STARTED);
    }

    /// The client is told `reason`, and nothing else, when the connection ends.
    fn assert_told(&self, reason: &str) {
        assert_eq!(self.session.disconnect_description, reason);
    }

    async fn shell_request(&mut self, ch: ServerChannelId) -> Option<bool> {
        let (reply, replied) = oneshot::channel();
        let _ = self
            .session
            .handle_server_handler_event(ServerHandlerEvent::ShellRequest(ch, reply))
            .await;
        replied.await.ok()
    }

    async fn exec_request(&mut self, ch: ServerChannelId) -> Option<bool> {
        self.exec_command(ch, "id").await
    }

    async fn exec_command(&mut self, ch: ServerChannelId, command: &'static str) -> Option<bool> {
        let (reply, replied) = oneshot::channel();
        let _ = self
            .session
            .handle_server_handler_event(ServerHandlerEvent::ExecRequest(
                ch,
                Bytes::from_static(command.as_bytes()),
                reply,
            ))
            .await;
        replied.await.ok()
    }
}

/// What the client reads when its session's recording could not start, and when
/// it failed later. Both are part of the contract with the client.
const NOT_STARTED: &str = "session refused: its recording could not be started";
const FAILED: &str = "session closed: its recording failed";

/// A command that dials the target or acts on it. A refused session may still
/// send `Disconnect`, or `Close` for a channel the target opened.
fn reaches_target(command: &RCCommand) -> bool {
    match command {
        RCCommand::Connect(_) => true,
        RCCommand::Channel(_, operation) => matches!(
            operation,
            ChannelOperation::OpenShell
                | ChannelOperation::OpenDirectTCPIP(_)
                | ChannelOperation::OpenDirectStreamlocal(_)
                | ChannelOperation::RequestEnv(..)
                | ChannelOperation::RequestShell
                | ChannelOperation::RequestExec(_)
                | ChannelOperation::RequestX11(_)
                | ChannelOperation::AgentForward
                | ChannelOperation::Data(_)
                | ChannelOperation::ExtendedData { .. }
        ),
        _ => false,
    }
}

fn data_sent(sent: &[RCCommand]) -> usize {
    sent.iter()
        .filter(|c| matches!(c, RCCommand::Channel(_, ChannelOperation::Data(_))))
        .count()
}

/// Session channels are confirmed to the client before the target is
/// connected, so those count against the cap too. Once the target is
/// connected only unanswered opens do.
/// The menu lasts as long as a terminal shows it: not past the last one's end,
/// nor past the session's. There is only ever one, and its memory counts.
#[tokio::test]
async fn the_target_menu_ends_with_its_terminals_and_with_the_session() {
    let ended = async |menu: &tokio::task::AbortHandle| {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !menu.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the menu goes on")
    };
    let running = |h: &Harness| {
        let menu = h.session.menu.as_ref().expect("a menu").task();
        assert!(!menu.is_finished());
        menu
    };

    let mut h = harness(false, false, Root::Usable).await;
    h.session.target = TargetSelection::Menu;
    // A close is only taken from an attached client.
    let _client = attach_client(&mut h.session).await;
    let (first, first_id) = h.open_session_channel(1);
    let (second, second_id) = h.open_session_channel(2);
    for id in [first_id, second_id] {
        h.session.channels.get_mut(&id).unwrap().mark_pty();
    }
    h.session
        .start_target_selection_menu(first_id)
        .await
        .unwrap();
    let replaced = running(&h);
    h.session
        .start_target_selection_menu(second_id)
        .await
        .unwrap();
    ended(&replaced).await;

    // A selection ends the menu that is there by then, and what a menu still
    // sent counts for nothing once it is over.
    let menu = running(&h);
    let selected = Event::Menu(MenuEvent::Selected(TargetId(Uuid::new_v4())));
    h.session.handle_event(selected).await.unwrap();
    ended(&menu).await;
    let before = h.session.channel_writer.data_queued();
    let abort = Event::Menu(MenuEvent::Abort);
    h.session.handle_event(abort).await.unwrap();
    assert_eq!(h.session.channel_writer.data_queued(), before);

    h.session
        .start_target_selection_menu(second_id)
        .await
        .unwrap();
    let menu = running(&h);
    h.session._channel_close(first).unwrap();
    running(&h);
    h.session._channel_close(second).unwrap();
    ended(&menu).await;

    let (_, id) = h.open_session_channel(3);
    h.session.start_target_selection_menu(id).await.unwrap();
    let menu = running(&h);
    drop(h);
    ended(&menu).await;
}

/// A menu that does not start leaves nothing counted, and one that is shown
/// already goes on, and counts until it ends.
#[tokio::test]
async fn a_menu_that_does_not_start_gives_its_room_back() {
    for shown in [false, true] {
        let mut h = harness(false, false, Root::Usable).await;
        let user = warpgate_core::user_memory::NodeMemory::default()
            .of(MemoryHolder::User(UserId(Uuid::new_v4())), "a");
        assert!(h.session.channel_inputs.memory().count_for(user.clone()));
        let (_, id) = h.open_session_channel(1);
        let mut expected = CONNECTION_COST;
        if shown {
            h.session.start_target_selection_menu(id).await.unwrap();
            expected += MENU_COST;
        }
        assert_eq!(user.used().0, expected);
        // Now the targets cannot be read.
        h.session.services.db.clone().close().await.unwrap();
        assert!(h.session.start_target_selection_menu(id).await.is_err());
        assert_eq!(h.session.menu.is_some(), shown);
        assert_eq!(user.used().0, expected);
        h.session.end_target_selection_menu();
        assert_eq!(user.used().0, CONNECTION_COST);
    }
}

/// While russh sends a client nothing, no more frames of the menu are drawn than
/// may wait: those in russh's queue count.
#[tokio::test]
async fn frames_of_the_menu_count_until_they_are_sent() {
    let mut h = harness(false, false, Root::Usable).await;
    h.session.target = TargetSelection::Menu;
    let _client = attach_client(&mut h.session).await;
    for n in 1..=2 {
        let (_, id) = h.open_session_channel(n);
        h.session.channels.get_mut(&id).unwrap().mark_pty();
        h.session.start_target_selection_menu(id).await.unwrap();
    }
    for width in 100..120 {
        let redraw = Event::MenuRedraw(width, 24);
        let sent = h.session.event_sender.try_send_once(redraw).await;
        assert!(sent.is_ok());
    }
    while let Ok(event) =
        tokio::time::timeout(Duration::from_millis(500), h.session.intake.next()).await
    {
        h.session.handle_event(event.unwrap()).await.unwrap();
    }
    assert_eq!(h.session.menu_frames.available_permits(), 0);
    // Two frames, on two terminals.
    assert_eq!(h.session.channel_writer.data_queued(), 4);
}

#[tokio::test]
async fn session_channels_opened_before_the_target_is_connected_are_capped() {
    let mut h = harness(false, false, Root::Usable).await;
    let cap = MAX_PENDING_CHANNEL_OPENS as u32;
    for n in 1..=cap {
        assert!(h.session.admit_client_open(server_channel(n)), "open {n}");
        h.open_session_channel(n);
    }
    assert!(!h.session.admit_client_open(server_channel(cap + 1)));

    h.session.rc_state = RCState::Connecting;
    assert!(!h.session.admit_client_open(server_channel(cap + 1)));

    h.connect().await;
    assert!(h.session.admit_client_open(server_channel(cap + 1)));
}

#[tokio::test]
async fn a_shell_whose_recording_cannot_start_never_reaches_the_target() {
    let mut h = harness(true, true, Root::Broken).await;
    h.connect().await;
    let (ch, _) = h.open_session_channel(1);
    let replied = h.shell_request(ch).await;
    let sent = h.drain();
    h.assert_refused(&sent);
    assert_ne!(replied, Some(true), "the shell request is not accepted");
}

#[tokio::test]
async fn an_exec_whose_recording_cannot_start_never_reaches_the_target() {
    let mut h = harness(true, true, Root::Broken).await;
    h.connect().await;
    let (ch, _) = h.open_session_channel(1);
    let replied = h.exec_request(ch).await;
    let sent = h.drain();
    h.assert_refused(&sent);
    assert_ne!(replied, Some(true), "the exec request is not accepted");
}

/// With refusal off (the default), the same failing start lets shell and
/// exec through, unrecorded.
#[tokio::test]
async fn with_refusal_off_shell_and_exec_go_through_unrecorded() {
    let mut h = harness(false, true, Root::Broken).await;
    h.connect().await;
    let (ch, _) = h.open_session_channel(1);
    h.exec_request(ch).await;
    let (ch, _) = h.open_session_channel(2);
    h.shell_request(ch).await;
    let sent = h.drain();
    assert!(
        sent.iter()
            .any(|x| matches!(x, RCCommand::Channel(_, ChannelOperation::RequestExec(_))))
    );
    assert!(
        sent.iter()
            .any(|x| matches!(x, RCCommand::Channel(_, ChannelOperation::RequestShell)))
    );
    assert!(!h.session.recording_refused);
    assert!(!h.closed(), "the connection stays open");
}

/// Recording switched off is not a failure: nothing is refused.
#[tokio::test]
async fn recording_switched_off_refuses_nothing() {
    let mut h = harness(true, false, Root::Broken).await;
    h.connect().await;
    let (ch, _) = h.open_session_channel(1);
    assert_eq!(h.shell_request(ch).await, Some(true));
    let sent = h.drain();
    assert!(
        sent.iter()
            .any(|x| matches!(x, RCCommand::Channel(_, ChannelOperation::RequestShell)))
    );
    assert!(!h.closed(), "the connection stays open");
}

/// The other side: a parked shell whose recording starts at the stamp is
/// dialled, so the test below would see a dial.
#[tokio::test]
async fn a_shell_parked_until_the_stamp_is_dialled_once_recorded() {
    let mut h = harness(true, true, Root::Usable).await;
    h.session.target = TargetSelection::AwaitingApproval;
    let (ch, _) = h.open_session_channel(1);
    assert_eq!(h.shell_request(ch).await, Some(true));
    let admitted = h.admit().await;
    h.session.stamp_approved_target(admitted).await.unwrap();
    let _ = h.session.maybe_connect_remote().await;
    let sent = h.drain();
    assert!(
        sent.iter().any(|c| matches!(c, RCCommand::Connect(_))),
        "not dialled: {sent:?}"
    );
    assert!(!h.session.recording_refused);
}

/// A shell requested before the target session exists (target menu or
/// approval gate) is parked and its recording starts at the stamp. If that
/// start fails, the session is closed and nothing dials the target afterwards,
/// so the shell request already queued for the target is never delivered. On
/// the menu path the failed stamp is only logged and the event loop goes on,
/// so a later request (here an exec on another channel) asks to connect.
#[tokio::test]
async fn a_shell_parked_until_the_stamp_whose_recording_fails_never_reaches_the_target() {
    let mut h = harness(true, true, Root::Broken).await;
    h.session.target = TargetSelection::AwaitingApproval;
    let (ch, _) = h.open_session_channel(1);
    assert_eq!(h.shell_request(ch).await, Some(true), "parked, not refused");
    assert!(matches!(
        &h.session.target_session,
        TargetSessionState::Awaiting { recordings, .. } if recordings.len() == 1
    ));
    assert!(!h.closed());

    let admitted = h.admit().await;
    assert!(h.session.stamp_approved_target(admitted).await.is_err());
    // Whatever asks to connect next: a later request on another channel, or
    // the caller after the stamp.
    let connected = h.session.maybe_connect_remote().await;
    let (other, _) = h.open_session_channel(2);
    h.exec_request(other).await;

    let sent = h.drain();
    assert!(
        !sent.iter().any(|c| matches!(c, RCCommand::Connect(_))),
        "dialled: {sent:?}"
    );
    assert!(connected.is_err());
    assert_eq!(h.session.rc_state, RCState::NotInitialized);
    assert!(h.session.recording_refused);
    h.assert_told(NOT_STARTED);
    assert!(h.closed(), "the connection is closed");
}

/// X11 and agent forwarding have no recorder: refused while recording is
/// required and on, and a channel the target opens for either is closed.
#[tokio::test]
async fn x11_and_agent_forwarding_are_refused_when_required() {
    for (refuse, enable) in [(true, true), (false, true), (true, false)] {
        let refused = refuse && enable;
        let mut h = harness(refuse, enable, Root::Usable).await;
        h.connect().await;
        let (ch, _) = h.open_session_channel(1);

        let (reply, x11) = oneshot::channel();
        let _ = h
            .session
            .handle_server_handler_event(ServerHandlerEvent::X11Request(
                ch,
                X11Request {
                    single_conection: false,
                    x11_auth_protocol: "MIT-MAGIC-COOKIE-1".into(),
                    x11_auth_cookie: "00".into(),
                    x11_screen_number: 0,
                },
                reply,
            ))
            .await;
        let (reply, agent) = oneshot::channel();
        let _ = h
            .session
            .handle_server_handler_event(ServerHandlerEvent::AgentForward(ch, reply))
            .await;
        assert_eq!(x11.await.ok(), Some(!refused), "{refuse} {enable}");
        assert_eq!(agent.await.ok(), Some(!refused), "{refuse} {enable}");

        let x11_channel = Uuid::new_v4();
        let agent_channel = Uuid::new_v4();
        h.session
            .handle_remote_event(RCEvent::X11(x11_channel, "127.0.0.1".into(), 6010, None))
            .await
            .unwrap();
        h.session
            .handle_remote_event(RCEvent::ForwardedAgent(agent_channel, None))
            .await
            .unwrap();

        let sent = h.drain();
        let requested = sent.iter().any(|c| {
            matches!(
                c,
                RCCommand::Channel(
                    _,
                    ChannelOperation::RequestX11(_) | ChannelOperation::AgentForward
                )
            )
        });
        assert_eq!(requested, !refused, "{refuse} {enable}: {sent:?}");
        for id in [x11_channel, agent_channel] {
            let closed = sent.iter().any(|c| {
                matches!(c, RCCommand::Channel(closed, ChannelOperation::Close) if *closed == id)
            });
            assert_eq!(closed, refused, "{refuse} {enable}: {sent:?}");
        }
    }
}

/// Data on a session channel before its shell, exec or subsystem request
/// has nowhere to be recorded: dropped when required, passed otherwise. The
/// client's extended data likewise.
#[tokio::test]
async fn data_before_a_session_channels_request_is_dropped_when_required() {
    for refuse in [true, false] {
        let mut h = harness(refuse, true, Root::Usable).await;
        h.connect().await;
        let (ch, _) = h.open_session_channel(1);
        h.session
            ._data(ch, Bytes::from_static(b"early"))
            .await
            .unwrap();
        h.session
            ._extended_data(ch, 1, Bytes::from_static(b"early"))
            .unwrap();
        let sent = h.drain();
        let forwarded = sent.iter().any(|c| {
            matches!(
                c,
                RCCommand::Channel(
                    _,
                    ChannelOperation::Data(_) | ChannelOperation::ExtendedData { .. }
                )
            )
        });
        assert_eq!(forwarded, !refuse, "refuse: {refuse}: {sent:?}");
        assert!(!h.closed());
    }
}

/// What the target sends on a session channel before its shell, exec or
/// subsystem request has nowhere to be recorded either: dropped when required,
/// one line for all of it, and passed otherwise. Output after the request
/// reaches the client.
#[tokio::test]
async fn output_before_a_session_channels_request_is_dropped_when_required() {
    for refuse in [true, false] {
        let mut h = harness(refuse, true, Root::Usable).await;
        h.connect().await;
        let (ch, channel) = h.open_session_channel(1);
        let _client = attach_client(&mut h.session).await;
        let output = || RCEvent::Output(channel, Bytes::from_static(b"output"));
        let error_output = || RCEvent::ExtendedData {
            channel,
            data: Bytes::from_static(b"output"),
            ext: 1,
        };

        let queued = h.session.channel_writer.data_queued();
        for event in [output(), error_output(), output()] {
            h.session.handle_remote_event(event).await.unwrap();
        }
        let passed = h.session.channel_writer.data_queued() - queued;
        assert_eq!(passed, if refuse { 0 } else { 3 }, "refuse: {refuse}");
        let lines = log_events()
            .lock()
            .unwrap()
            .iter()
            .filter(|values| values.get("channel") == Some(&channel.to_string()))
            .filter(|values| values.get("from").is_some_and(|from| from == "target"))
            .count();
        assert_eq!(lines, usize::from(refuse), "refuse: {refuse}");

        assert_eq!(h.exec_request(ch).await, Some(true));
        let queued = h.session.channel_writer.data_queued();
        for event in [output(), error_output()] {
            h.session.handle_remote_event(event).await.unwrap();
        }
        let passed = h.session.channel_writer.data_queued() - queued;
        assert_eq!(passed, 2, "refuse: {refuse}: after the request");
        assert!(!h.session.recording_refused);
        assert!(!h.closed());
    }
}

/// An exec request that is refused before it is recorded (its command is not
/// UTF-8) is no request: what the client sends next has no recording, so it is
/// still dropped when a recording is required.
#[tokio::test]
async fn data_after_an_exec_request_that_was_refused_is_dropped_when_required() {
    let mut h = harness(true, true, Root::Usable).await;
    h.connect().await;
    let (ch, _) = h.open_session_channel(1);
    let (reply, replied) = oneshot::channel();
    let refused = h
        .session
        .handle_server_handler_event(ServerHandlerEvent::ExecRequest(
            ch,
            Bytes::from_static(b"\xff"),
            reply,
        ))
        .await;
    assert!(refused.is_err() && replied.await.is_err(), "refused");
    h.client_sends(ch, b"unrecorded").await;

    let sent = h.drain();
    assert!(!sent.iter().any(reaches_target), "{sent:?}");
    assert!(!h.closed());
}

/// A handle for a direct forward a client is opening, and that client's
/// connection, which must outlive it. The connection ends once the open is
/// answered, with whether it was accepted.
async fn direct_open_handle() -> (ClientOpenReply, tokio::task::JoinHandle<bool>) {
    use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
    use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
    use warpgate_common::helpers::rng::get_crypto_rng;

    struct Client;
    impl russh::client::Handler for Client {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    struct Server(UnboundedSender<ChannelOpenHandle>);
    impl russh::server::Handler for Server {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            _: russh::Channel<Msg>,
            _: &str,
            _: u32,
            _: &str,
            _: u32,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            let _ = self.0.send(reply);
            Ok(())
        }
    }

    let (server_stream, client_stream) = tokio::io::duplex(1 << 16);
    let mut config = russh::server::Config::default();
    config.keys = vec![PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()];
    let (tx, mut handles) = tokio::sync::mpsc::unbounded_channel();
    let client = tokio::spawn(async move {
        let server = async {
            if let Ok(running) =
                russh::server::run_stream(Arc::new(config), server_stream, Server(tx)).await
            {
                let _ = running.await;
            }
        };
        let client = async {
            let mut client = russh::client::connect_stream(
                Arc::new(russh::client::Config::default()),
                client_stream,
                Client,
            )
            .await
            .unwrap();
            client.authenticate_none("alice").await.unwrap();
            client
                .channel_open_direct_tcpip("db", 5432, "127.0.0.1", 40000)
                .await
                .is_ok()
        };
        tokio::join!(server, client).1
    });
    let reply = ClientOpenReply::new(handles.recv().await.unwrap(), ChannelInputs::default(), 0);
    (reply, client)
}

/// Every request that starts a recorded session starts its recording before the
/// target is dialled, so with a recording that cannot start the target sees no
/// connection at all. With a usable recording the target is dialled.
#[tokio::test]
async fn the_target_is_dialled_only_once_the_recording_has_started() {
    for root in [Root::Broken, Root::Usable] {
        for request in ["shell", "exec", "forward"] {
            let mut h = harness(true, true, root).await;
            let admitted = h.admit().await;
            h.session.stamp_approved_target(admitted).await.unwrap();
            assert_eq!(h.session.rc_state, RCState::NotInitialized);

            let mut client = None;
            match request {
                "shell" => {
                    let (ch, _) = h.open_session_channel(1);
                    h.shell_request(ch).await;
                }
                "exec" => {
                    let (ch, _) = h.open_session_channel(1);
                    h.exec_request(ch).await;
                }
                _ => {
                    let (open, connection) = direct_open_handle().await;
                    client = Some(connection);
                    h.session
                        ._channel_open_direct_tcpip(
                            server_channel(1),
                            DirectTCPIPParams {
                                host_to_connect: "db".into(),
                                port_to_connect: 5432,
                                originator_address: "127.0.0.1".into(),
                                originator_port: 40000,
                            },
                            open,
                        )
                        .await;
                }
            }

            let sent = h.drain();
            if matches!(root, Root::Broken) {
                h.assert_refused(&sent);
            } else {
                let dialled = sent.iter().any(|c| matches!(c, RCCommand::Connect(_)));
                assert!(dialled, "{request}: not dialled: {sent:?}");
                assert!(!h.closed(), "{request}");
            }
            if let Some(client) = client {
                client.abort();
            }
        }
    }
}

/// A recorded shell whose recording files then fail, as on a full disk.
async fn recorded_shell(refuse: bool) -> (Harness, ServerChannelId) {
    let mut h = harness(refuse, true, Root::Usable).await;
    h.connect().await;
    let (ch, _) = h.open_session_channel(1);
    assert_eq!(h.shell_request(ch).await, Some(true));
    h.session
        ._data(ch, Bytes::from_static(b"recorded"))
        .await
        .unwrap();
    assert_eq!(data_sent(&h.drain()), 1);
    assert!(
        fail_open_recording_files(&h.root) >= 2,
        "the data and index files were broken"
    );
    (h, ch)
}

/// A shell channel whose recording starts on files that cannot be written (a
/// full disk). Required: the session closes before anything of the channel
/// reaches the target. Otherwise the channel goes on, its first writes not
/// waited for.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_shell_recording_that_cannot_be_written_follows_the_setting_at_start() {
    for required in [true, false] {
        let mut h = harness(required, true, Root::Usable).await;
        h.connect().await;
        let TargetSessionState::Stamped(stamped) = &h.session.target_session else {
            panic!("stamped by connect");
        };
        let target_session = stamped.id;
        let (ch, _) = h.open_session_channel(1);
        let root = h.root.clone();
        let mut broken = 0;
        let replied = {
            let mut request = std::pin::pin!(h.shell_request(ch));
            // The files are opened and first written within the request. They are
            // broken after each of its steps; the recording's writer is another
            // task of this single-threaded runtime, so it cannot write in between.
            std::future::poll_fn(|cx| {
                let replied = request.as_mut().poll(cx);
                broken = broken.max(fail_open_recording_files(&root));
                replied
            })
            .await
        };
        assert!(broken > 0, "the recording's files were opened and broken");

        let sent = h.drain();
        assert_eq!(h.closed(), required, "required: {required}: closed");
        assert_eq!(h.session.recording_refused, required);
        if required {
            assert!(!sent.iter().any(reaches_target), "sent: {sent:?}");
            assert_ne!(replied, Some(true), "the shell request is not accepted");
            h.assert_told(FAILED);
            let lines = failed_recording_lines(&target_session);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0]["stage"], "write");
            assert_eq!(lines[0]["required"], "true");
        } else {
            assert_eq!(replied, Some(true));
            assert!(
                sent.iter()
                    .any(|c| matches!(c, RCCommand::Channel(_, ChannelOperation::RequestShell))),
                "sent: {sent:?}"
            );
            h.assert_told("");
        }
    }
}

/// Sends input until the session sees the failure (writes are queued, so the
/// first ones after the break can still be accepted). Returns how many inputs
/// were sent and how many reached the target.
async fn input_until_failure(
    h: &mut Harness,
    ch: ServerChannelId,
    required: bool,
) -> (usize, usize) {
    let mut inputs = 0;
    let mut forwarded = 0;
    for _ in 0..1000 {
        let _ = h.session._data(ch, Bytes::from_static(b"input")).await;
        inputs += 1;
        forwarded += data_sent(&h.drain());
        let seen = if required {
            h.closed()
        } else {
            h.session.services.recordings.failed_recordings() > 0
        };
        if seen {
            return (inputs, forwarded);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the recording never failed");
}

/// Required recording failing mid-session: the session closes, the input
/// whose recording failed never reaches the target, and nothing passes after.
#[tokio::test]
async fn input_whose_recording_fails_closes_the_session_when_required() {
    let (mut h, ch) = recorded_shell(true).await;
    let (inputs, forwarded) = input_until_failure(&mut h, ch, true).await;
    assert!(h.session.recording_refused);
    h.assert_told(FAILED);
    assert_eq!(
        forwarded,
        inputs - 1,
        "the input whose recording failed was not forwarded"
    );

    let _ = h.session._data(ch, Bytes::from_static(b"after")).await;
    let _ = h
        .session
        ._extended_data(ch, 1, Bytes::from_static(b"after"));
    let sent = h.drain();
    assert!(!sent.iter().any(reaches_target), "{sent:?}");
}

/// Not required: the session goes on unrecorded and all input reaches the
/// target.
#[tokio::test]
async fn with_refusal_off_a_failing_recording_closes_nothing() {
    let (mut h, ch) = recorded_shell(false).await;
    let (inputs, forwarded) = input_until_failure(&mut h, ch, false).await;
    assert_eq!(forwarded, inputs);
    for _ in 0..3 {
        h.session
            ._data(ch, Bytes::from_static(b"after"))
            .await
            .unwrap();
    }
    assert_eq!(data_sent(&h.drain()), 3);
    assert!(!h.session.recording_refused);
    assert!(!h.closed());
}

/// A forward's recording that cannot start refuses the forward when
/// required, and lets it through unrecorded otherwise.
#[tokio::test]
async fn a_forward_whose_recording_cannot_start_follows_the_setting() {
    for refuse in [true, false] {
        let mut h = harness(refuse, true, Root::Broken).await;
        h.connect().await;
        let owner = h.session.recording_owner();
        let TargetSessionState::Stamped(stamped) = &mut h.session.target_session else {
            panic!("stamped by connect");
        };
        let recorded = stamped
            .record_connection(
                &h.session.services.recordings,
                &owner,
                (
                    TrafficRecorderKey::Tcp("db".into(), 5432),
                    SshRecordingMetadata::DirectTcpIp {
                        host: "db".into(),
                        port: 5432,
                    },
                    TrafficConnectionParams::Tcp {
                        dst_addr: Ipv4Addr::new(2, 2, 2, 2),
                        dst_port: 5432,
                        src_addr: Ipv4Addr::new(1, 1, 1, 1),
                        src_port: 40000,
                    },
                ),
            )
            .await;
        assert_eq!(recorded.is_err(), refuse, "refuse: {refuse}");
        match recorded {
            Ok(recorder) => assert!(recorder.is_none(), "unrecorded"),
            Err(error) => assert_eq!(error.to_string(), NOT_STARTED),
        }
    }
}

/// A direct forward to a socket whose recording cannot start is refused: the
/// client's open is rejected and nothing reaches the target.
#[tokio::test]
async fn a_refused_direct_streamlocal_forward_never_reaches_the_target() {
    let mut h = harness(true, true, Root::Broken).await;
    h.connect().await;
    let (open, client) = direct_open_handle().await;
    h.session
        ._channel_open_direct_streamlocal(server_channel(1), "/run/app.sock".into(), open)
        .await;
    let sent = h.drain();
    h.assert_refused(&sent);
    let accepted = tokio::time::timeout(Duration::from_secs(10), client)
        .await
        .expect("the client's open is answered")
        .unwrap();
    assert!(!accepted, "the client's open is rejected");
}

/// A direct forward opened while the target session waits is held, and starts
/// its recording when the target is approved. Required: a recording that cannot
/// start refuses it, so the client's open is rejected, no open is sent and the
/// target is not dialled. Otherwise its open goes to the target unrecorded.
#[tokio::test]
async fn a_forward_held_until_the_stamp_follows_the_setting() {
    for required in [true, false] {
        let mut h = harness(required, true, Root::Broken).await;
        h.session.target = TargetSelection::AwaitingApproval;
        let (open, client) = direct_open_handle().await;
        h.session
            ._channel_open_direct_tcpip(
                server_channel(1),
                DirectTCPIPParams {
                    host_to_connect: "db".into(),
                    port_to_connect: 5432,
                    originator_address: "127.0.0.1".into(),
                    originator_port: 40000,
                },
                open,
            )
            .await;
        assert!(
            matches!(
                &h.session.target_session,
                TargetSessionState::Awaiting { direct_opens, .. } if direct_opens.len() == 1
            ),
            "required: {required}: held"
        );
        assert!(!h.drain().iter().any(reaches_target));
        assert!(!h.closed());

        let admitted = h.admit().await;
        let _ = h.session.stamp_approved_target(admitted).await;
        let _ = h.session.maybe_connect_remote().await;

        let sent = h.drain();
        if required {
            h.assert_refused(&sent);
            let accepted = tokio::time::timeout(Duration::from_secs(10), client)
                .await
                .expect("the client's open is answered")
                .unwrap();
            assert!(!accepted, "the client's open is rejected");
        } else {
            assert!(
                sent.iter().any(|c| matches!(
                    c,
                    RCCommand::Channel(_, ChannelOperation::OpenDirectTCPIP(_))
                )),
                "the open is sent: {sent:?}"
            );
            assert!(!h.session.recording_refused);
            assert!(!h.closed());
            client.abort();
        }
    }
}

/// Not required: target output whose recording fails closes nothing, and later
/// output still goes to the client.
#[tokio::test]
async fn with_refusal_off_output_whose_recording_fails_closes_nothing() {
    let (mut h, ch) = recorded_shell(false).await;
    let channel = h.session.map_channel(ch).unwrap();
    let _client = attach_client(&mut h.session).await;
    for _ in 0..1000 {
        h.session
            .handle_remote_event(RCEvent::Output(channel, Bytes::from_static(b"output")))
            .await
            .unwrap();
        if h.session.services.recordings.failed_recordings() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        h.session.services.recordings.failed_recordings() > 0,
        "the recording never failed"
    );

    let queued = h.session.channel_writer.data_queued();
    h.session
        .handle_remote_event(RCEvent::Output(channel, Bytes::from_static(b"after")))
        .await
        .unwrap();
    h.session
        .handle_remote_event(RCEvent::ExtendedData {
            channel,
            data: Bytes::from_static(b"after"),
            ext: 1,
        })
        .await
        .unwrap();
    assert_eq!(
        h.session.channel_writer.data_queued(),
        queued + 2,
        "stdout and stderr still go to the client"
    );
    assert!(!h.session.recording_refused);
    assert!(!h.closed());
}

/// A forward the target opens whose recording cannot start: required, the
/// connection closes and no channel is opened to the client. Otherwise it opens
/// unrecorded.
#[tokio::test]
async fn a_reverse_forward_whose_recording_cannot_start_follows_the_setting() {
    for required in [true, false] {
        let mut h = harness(required, true, Root::Broken).await;
        h.connect().await;
        let _client = attach_client(&mut h.session).await;
        let id = Uuid::new_v4();
        h.session
            .handle_remote_event(RCEvent::ForwardedTcpIp(id, forwarded_tcpip(), None))
            .await
            .unwrap();

        let opening = h.session.channels.get(&id).is_some();
        assert_eq!(opening, !required, "required: {required}: opened");
        assert_eq!(h.closed(), required, "required: {required}: closed");
        assert_eq!(h.session.recording_refused, required);
        h.assert_told(if required { NOT_STARTED } else { "" });
    }
}

/// A client handle for the session to write to. The returned stream is the
/// client's end; nothing reads it.
async fn attach_client(session: &mut ServerSession) -> tokio::io::DuplexStream {
    use russh::keys::{Algorithm, PrivateKey};
    use tokio::io::AsyncWriteExt;
    use warpgate_common::helpers::rng::get_crypto_rng;

    struct Client;
    impl russh::server::Handler for Client {
        type Error = russh::Error;
    }
    let (server, mut client) = tokio::io::duplex(1 << 16);
    client.write_all(b"SSH-2.0-test\r\n").await.unwrap();
    let mut config = russh::server::Config::default();
    config.keys = vec![PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()];
    let running = russh::server::run_stream(Arc::new(config), server, Client)
        .await
        .unwrap();
    session.session_handle = Some(running.handle());
    client
}

/// While the client takes nothing, exit statuses, ends of output and closes of
/// the target are taken in only as far as there are slots, like its output, and
/// everything is once the client takes it.
#[tokio::test]
async fn every_event_of_the_target_waits_for_a_slot() {
    const CHANNELS: u32 = 200;
    let mut h = harness(false, false, Root::Usable).await;
    h.connect().await;
    let _client = attach_client(&mut h.session).await;
    let slots = h.session.channel_writer.data_slots();
    let sender = h.session.event_sender.clone();
    let channels: Vec<_> = (1..=CHANNELS)
        .map(|n| h.open_session_channel(n).1)
        .collect();
    tokio::spawn(async move {
        for channel in channels {
            for event in [
                RCEvent::Eof(channel),
                RCEvent::ExitStatus(channel, 0),
                RCEvent::Close(channel),
            ] {
                let _ = sender.send_once(Event::Client(event)).await;
            }
        }
    });

    let mut taken = 0;
    while let Ok(event) =
        tokio::time::timeout(Duration::from_millis(500), h.session.intake.next()).await
    {
        h.session.handle_event(event.unwrap()).await.unwrap();
        taken += 1;
    }
    assert_eq!(slots.available_permits(), 0);
    // A held-back end of output takes no slot of its own, and russh's queue
    // takes a few.
    assert!(
        taken < 3 * crate::server::OUTBOUND_DATA_SLOTS,
        "{taken} events were taken in"
    );
}

/// The recording files under `root`.
fn recording_files(root: &std::path::Path) -> Vec<PathBuf> {
    let mut found = vec![];
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(recording_files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

/// The data items in the recordings under `root`, in order; `true` marks an
/// exec's command.
fn recorded_items(root: &std::path::Path) -> Vec<(TerminalRecordingStreamId, Vec<u8>, bool)> {
    let mut items = vec![];
    for path in recording_files(root) {
        let text = std::fs::read_to_string(path).unwrap();
        for line in text.lines() {
            if let Ok(TerminalRecordingItem::Data {
                stream,
                data,
                command,
                ..
            }) = serde_json::from_str(line)
            {
                items.push((stream, data.to_vec(), command));
            }
        }
    }
    items
}

/// What the recordings under `root` hold for each stream, in order, without the
/// commands.
fn recorded_streams(root: &std::path::Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (mut input, mut output, mut error) = (vec![], vec![], vec![]);
    for (stream, data, _) in recorded_items(root).into_iter().filter(|item| !item.2) {
        match stream {
            TerminalRecordingStreamId::Input => input.extend(data),
            TerminalRecordingStreamId::Output => output.extend(data),
            TerminalRecordingStreamId::Error => error.extend(data),
        }
    }
    (input, output, error)
}

/// The client data and EOFs among `sent`, in order (`None`: an EOF).
fn forwarded_input(sent: &[RCCommand]) -> Vec<Option<Vec<u8>>> {
    sent.iter()
        .filter_map(|c| match c {
            RCCommand::Channel(_, ChannelOperation::Data(data)) => Some(Some(data.to_vec())),
            RCCommand::Channel(_, ChannelOperation::Eof) => Some(None),
            _ => None,
        })
        .collect()
}

fn forwarded_tcpip() -> crate::ForwardedTcpIpParams {
    crate::ForwardedTcpIpParams {
        connected_address: "127.0.0.1".into(),
        connected_port: 8080,
        originator_address: "10.0.0.2".into(),
        originator_port: 40000,
    }
}

impl Harness {
    /// Held by an approval gate: no target session, nothing dialled.
    async fn gated(refuse: bool) -> (Self, ServerChannelId, Uuid) {
        let mut h = harness(refuse, true, Root::Usable).await;
        h.session.target = TargetSelection::AwaitingApproval;
        let (ch, channel) = h.open_session_channel(1);
        (h, ch, channel)
    }

    /// The gate approves: the target session exists and the parked recordings
    /// start.
    async fn gate_opens(&mut self) -> Result<()> {
        let admitted = self.admit().await;
        self.session.stamp_approved_target(admitted).await
    }

    fn parked(&self) -> usize {
        match &self.session.target_session {
            TargetSessionState::Awaiting { recordings, .. } => recordings.len(),
            TargetSessionState::Stamped(_) => 0,
        }
    }

    /// The recordings root becomes a regular file: no recording can start.
    fn break_root(&self) {
        std::fs::remove_dir(&self.root).unwrap();
        std::fs::write(&self.root, "not a directory").unwrap();
    }

    async fn client_sends(&mut self, ch: ServerChannelId, data: &'static [u8]) {
        self.session
            .handle_server_handler_event(ServerHandlerEvent::Data(
                ch,
                Bytes::from_static(data),
                oneshot::channel().0,
            ))
            .await
            .unwrap();
    }

    async fn client_ends_input(&mut self, ch: ServerChannelId) {
        self.session
            .handle_server_handler_event(ServerHandlerEvent::ChannelEof(ch, oneshot::channel().0))
            .await
            .unwrap();
    }

    async fn client_closes(&mut self, ch: ServerChannelId) {
        let (reply, closing) = oneshot::channel();
        self.session
            .handle_server_handler_event(ServerHandlerEvent::ChannelClose(ch, reply))
            .await
            .unwrap();
        assert_eq!(closing.await, Ok(()));
    }

    async fn subsystem_request(&mut self, ch: ServerChannelId, name: &str) -> bool {
        let (reply, replied) = oneshot::channel();
        self.session
            .handle_server_handler_event(ServerHandlerEvent::SubsystemRequest(
                ch,
                name.into(),
                reply,
            ))
            .await
            .unwrap();
        replied.await.unwrap()
    }

    /// What the channel's recording holds once every write has reached it.
    async fn recorded(&mut self, channel: Uuid) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let audit = &mut self.session.channels.get_mut(&channel).unwrap().audit;
        audit.write_recording_header().await.unwrap();
        recorded_streams(&self.root)
    }
}

fn subsystems_sent(sent: &[RCCommand]) -> Vec<&str> {
    sent.iter()
        .filter_map(|c| match c {
            RCCommand::Channel(_, ChannelOperation::RequestSubsystem(name)) => Some(name.as_str()),
            _ => None,
        })
        .collect()
}

/// The subsystem names on the lines logged for refusals on `channel`.
fn refused_subsystem_lines(channel: Uuid) -> Vec<String> {
    let channel = channel.to_string();
    log_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|values| values.get("channel") == Some(&channel))
        .filter_map(|values| values.get("subsystem").cloned())
        .collect()
}

/// A subsystem has no recorder. Required (and recording on): an SFTP request
/// and any other are answered with a failure and never reach the target, one
/// line is logged for each, the channel goes on waiting for a request and the
/// session goes on. Not required, or recording switched off: the request goes
/// to the target and is accepted.
#[tokio::test]
async fn a_subsystem_request_is_refused_when_required() {
    for (required, enable) in [(true, true), (false, true), (true, false)] {
        let refused = required && enable;
        let mut h = harness(required, enable, Root::Usable).await;
        h.connect().await;
        for (n, name) in [(1, "sftp"), (2, "netconf")] {
            let case = format!("required: {required}, recording: {enable}, {name}");
            let (ch, channel) = h.open_session_channel(n);

            let accepted = h.subsystem_request(ch, name).await;

            let sent = h.drain();
            let awaits = h.session.channels.get(&channel).unwrap().awaits_request();
            let lines = refused_subsystem_lines(channel);
            assert_eq!(accepted, !refused, "{case}");
            assert_eq!(awaits, refused, "{case}");
            if refused {
                assert!(sent.is_empty(), "{case}: sent to the target: {sent:?}");
                assert_eq!(lines, [format!("{:?}", known_program(name))], "{case}");
            } else {
                assert_eq!(subsystems_sent(&sent), [name], "{case}: {sent:?}");
                assert!(lines.is_empty(), "{case}: {lines:?}");
            }
            assert!(!h.session.recording_refused, "{case}");
            assert!(!h.closed(), "{case}: the session goes on");
        }
    }
}

/// A subsystem request made while an approval gate holds the session.
/// Required: it is refused there and then, so nothing is queued for the target;
/// a request made after the gate is refused too. Not required: the request is
/// queued for the target.
#[tokio::test]
async fn a_subsystem_request_at_an_approval_gate_is_refused_when_required() {
    for required in [true, false] {
        let (mut h, held, channel) = Harness::gated(required).await;

        assert_eq!(h.subsystem_request(held, "sftp").await, !required);
        let sent = h.drain();
        assert_eq!(sent.is_empty(), required, "queued: {sent:?}");
        assert!(
            matches!(h.session.target, TargetSelection::AwaitingApproval),
            "the gate still holds the session"
        );

        h.connect().await;
        let (ch, after) = h.open_session_channel(2);
        assert_eq!(h.subsystem_request(ch, "after-the-gate").await, !required);
        let sent = h.drain();
        if required {
            assert!(sent.is_empty(), "sent: {sent:?}");
        } else {
            assert_eq!(subsystems_sent(&sent), ["after-the-gate"]);
        }
        for channel in [channel, after] {
            assert_eq!(
                refused_subsystem_lines(channel).len(),
                usize::from(required)
            );
        }
        assert!(!h.closed(), "the session goes on");
    }
}

/// A subsystem request on a channel that has already run a shell is refused
/// like any other; the shell's channel and the session go on.
#[tokio::test]
async fn a_subsystem_request_on_a_channel_that_ran_a_shell_is_refused_when_required() {
    let mut h = harness(true, true, Root::Usable).await;
    h.connect().await;
    let (ch, channel) = h.open_session_channel(1);
    assert_eq!(h.shell_request(ch).await, Some(true));
    let shell = h.drain();
    assert!(
        shell.iter().any(|c| matches!(
            c,
            RCCommand::Channel(id, ChannelOperation::RequestShell) if *id == channel
        )),
        "the shell went to the target: {shell:?}"
    );

    assert!(!h.subsystem_request(ch, "sftp").await);

    let sent = h.drain();
    assert!(sent.is_empty(), "sent to the target: {sent:?}");
    assert_eq!(refused_subsystem_lines(channel), [format!("{:?}", "sftp")]);
    assert!(!h.session.recording_refused);
    assert!(!h.closed(), "the session goes on");
}

/// An exec is recorded whatever it runs: an SFTP server started as a command
/// has its packets, binary as they are, in the recording in both directions,
/// with what it writes to stderr.
#[tokio::test]
async fn an_execd_sftp_server_has_its_data_recorded_when_required() {
    // SSH_FXP_INIT and SSH_FXP_VERSION, version 3.
    const INIT: &[u8] = &[0, 0, 0, 5, 1, 0, 0, 0, 3];
    const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];
    for command in ["/usr/lib/openssh/sftp-server", "internal-sftp"] {
        let mut h = harness(true, true, Root::Usable).await;
        h.connect().await;
        let (ch, channel) = h.open_session_channel(1);
        assert_eq!(h.exec_command(ch, command).await, Some(true), "{command}");
        h.client_sends(ch, INIT).await;
        assert_eq!(forwarded_input(&h.drain()), [Some(INIT.to_vec())]);
        // No client is attached, so the write to it may fail: the recording
        // comes first.
        let _ = h
            .session
            .handle_remote_event(RCEvent::Output(channel, Bytes::from_static(VERSION)))
            .await;
        let _ = h
            .session
            .handle_remote_event(RCEvent::ExtendedData {
                channel,
                data: Bytes::from_static(b"debug1"),
                ext: 1,
            })
            .await;

        let (input, output, error) = h.recorded(channel).await;
        assert_eq!(input, INIT, "{command}: the client's packets");
        assert_eq!(output, VERSION, "{command}: the server's packets");
        assert_eq!(error, b"debug1", "{command}: the server's stderr");
    }
}

/// Runs an scp transfer with `record_scp` off, with data in both directions.
async fn scp_with_record_scp_off(required: bool) -> (Harness, Uuid) {
    let mut h = harness(required, true, Root::Usable).await;
    let mut parameters = Parameters::Entity::get(&h.session.services.db)
        .await
        .unwrap()
        .into_active_model();
    parameters.record_scp = Set(false);
    parameters.update(&h.session.services.db).await.unwrap();
    h.connect().await;
    let (ch, channel) = h.open_session_channel(1);
    assert_eq!(h.exec_command(ch, "scp -t /tmp/upload").await, Some(true));
    h.client_sends(ch, b"client-bytes").await;
    let sent = h.drain();
    assert!(
        sent.iter()
            .any(|c| matches!(c, RCCommand::Channel(_, ChannelOperation::RequestExec(_)))),
        "the exec reaches the target: {sent:?}"
    );
    assert_eq!(forwarded_input(&sent), [Some(b"client-bytes".to_vec())]);
    let _ = h
        .session
        .handle_remote_event(RCEvent::Output(
            channel,
            Bytes::from_static(b"server-bytes"),
        ))
        .await;
    (h, channel)
}

fn scp_override_lines(h: &Harness) -> Vec<HashMap<&'static str, String>> {
    let session = h.session.id.to_string();
    log_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|values| values.get("session") == Some(&session))
        .filter(|values| {
            values
                .get("message")
                .is_some_and(|m| m.contains("record_scp is off"))
        })
        .cloned()
        .collect()
}

/// With recording required, `record_scp` off does not stop an scp transfer from
/// being recorded, in both directions, and one line says so, with the session
/// and without the command.
#[tokio::test]
async fn an_scp_exec_is_recorded_when_required_though_record_scp_is_off() {
    let (mut h, channel) = scp_with_record_scp_off(true).await;
    let (input, output, _) = h.recorded(channel).await;
    assert_eq!(input, b"client-bytes", "the client's data");
    assert_eq!(output, b"server-bytes", "the target's data");
    let lines = scp_override_lines(&h);
    assert_eq!(lines.len(), 1, "one line: {lines:?}");
    assert!(
        !format!("{lines:?}").contains("/tmp/upload"),
        "no command text: {lines:?}"
    );
}

/// Without recording required, `record_scp` off still leaves an scp transfer
/// unrecorded.
#[tokio::test]
async fn an_scp_exec_is_not_recorded_when_not_required_and_record_scp_is_off() {
    let (h, _) = scp_with_record_scp_off(false).await;
    assert!(recording_files(&h.root).is_empty());
    assert!(scp_override_lines(&h).is_empty(), "no override line");
}

/// The events logged so far that contain `text`, in any field.
fn events_containing(text: &str) -> Vec<String> {
    log_events()
        .lock()
        .unwrap()
        .iter()
        .map(|values| format!("{values:?}"))
        .filter(|event| event.contains(text))
        .collect()
}

/// The `command` and `command_length` logged with `message` for `channel`.
fn logged_command(channel: Uuid, message: &str) -> Vec<(String, String)> {
    let channel = channel.to_string();
    log_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|values| values.get("channel") == Some(&channel))
        .filter(|values| values.get("message").is_some_and(|m| m.contains(message)))
        .map(|values| (values["command"].clone(), values["command_length"].clone()))
        .collect()
}

/// An exec's command is logged as `program` and its length, and its recording
/// starts with the whole of it, ahead of any input. With `held`, the recording
/// waits in that state for the target session first.
async fn exec_command_is_recorded_and_not_logged(
    held: Option<fn() -> TargetSelection>,
    command: &'static str,
    program: &str,
    marker: &str,
) {
    for required in [true, false] {
        let mut h = harness(required, true, Root::Usable).await;
        if let Some(state) = held {
            h.session.target = state();
        } else {
            h.connect().await;
        }
        let (ch, channel) = h.open_session_channel(1);
        assert_eq!(h.exec_command(ch, command).await, Some(true));
        if held.is_some() {
            assert_eq!(h.parked(), 1, "required: {required}");
            h.gate_opens().await.unwrap();
            h.session.target = TargetSelection::Connected;
        }
        h.client_sends(ch, b"typed").await;

        assert_eq!(h.recorded(channel).await.0, b"typed");
        assert_eq!(
            recorded_items(&h.root),
            [
                (
                    TerminalRecordingStreamId::Input,
                    command.as_bytes().to_vec(),
                    true
                ),
                (TerminalRecordingStreamId::Input, b"typed".to_vec(), false),
            ],
            "required: {required}"
        );
        assert_eq!(
            logged_command(channel, "Exec command"),
            [(program.to_owned(), command.len().to_string())]
        );
    }
    let events = events_containing(marker);
    assert!(events.is_empty(), "{events:?}");
}

#[tokio::test]
async fn an_exec_command_is_recorded_and_not_logged() {
    exec_command_is_recorded_and_not_logged(
        None,
        "/usr/bin/curl -H 'X-Key: marker-direct'",
        "curl",
        "marker-direct",
    )
    .await;
}

#[tokio::test]
async fn an_exec_command_at_an_approval_gate_is_recorded_and_not_logged() {
    exec_command_is_recorded_and_not_logged(
        Some(|| TargetSelection::AwaitingApproval),
        "KEY=marker-gated /usr/bin/curl -H 'X-Key: marker-gated'",
        WITHHELD,
        "marker-gated",
    )
    .await;
}

#[tokio::test]
async fn an_unrecorded_scp_command_is_not_logged() {
    let (h, channel) = scp_with_record_scp_off(false).await;
    assert!(recording_files(&h.root).is_empty());
    assert_eq!(
        logged_command(channel, "Exec command"),
        [("scp".to_owned(), "18".to_owned())]
    );
    assert!(!events_containing("Not recording SCP exec session").is_empty());
    let events = events_containing("/tmp/upload");
    assert!(events.is_empty(), "{events:?}");
}

#[tokio::test]
async fn a_command_that_is_not_utf8_is_not_logged() {
    let mut h = harness(false, true, Root::Usable).await;
    h.connect().await;
    let (ch, channel) = h.open_session_channel(1);
    let result = h
        .session
        .handle_server_handler_event(ServerHandlerEvent::ExecRequest(
            ch,
            Bytes::from_static(b"curl marker-bytes \xff"),
            oneshot::channel().0,
        ))
        .await;
    if let Err(error) = result {
        assert!(!format!("{error:?}").contains("marker"), "{error:?}");
    }
    let sent = h.drain();
    assert!(!sent.iter().any(reaches_target), "{sent:?}");
    assert_eq!(
        logged_command(channel, "invalid UTF-8"),
        [(WITHHELD.to_owned(), "19".to_owned())]
    );
    let events = events_containing("marker-bytes");
    assert!(events.is_empty(), "{events:?}");
}

/// Environment values, an unknown subsystem's name and client data stay out of
/// the log at every level.
#[tokio::test]
async fn what_a_client_sends_a_channel_is_not_logged() {
    let mut h = harness(false, true, Root::Usable).await;
    h.connect().await;
    let (ch, _) = h.open_session_channel(1);
    // `log_events` holds nothing below INFO.
    let log = warpgate_common_http::test_log::capture();
    h.client_sends(ch, b"marker-sent data").await;
    h.session
        .handle_server_handler_event(ServerHandlerEvent::EnvRequest(
            ch,
            "LC_KEY".into(),
            "marker-sent value".into(),
            oneshot::channel().0,
        ))
        .await
        .unwrap();
    assert!(h.subsystem_request(ch, "marker-sent subsystem").await);
    let log = log.text();
    for expected in [
        "length=16",
        "name=LC_KEY value_length=17",
        "Requesting subsystem <withheld>",
    ] {
        assert!(log.contains(expected), "{expected}: {log}");
    }
    assert!(!log.contains("marker-sent"), "{log}");
}

/// What a request takes of the connection's limit follows the request to the
/// target, and is given back when the channel is closed before that; for a
/// channel that is gone it is given back at once.
#[tokio::test]
async fn a_requests_charge_follows_it_to_the_target() {
    let limit = crate::input_budget::Budget::new(100);
    let budgets = crate::input_budget::RequestBudgets::new(100, limit.clone(), None, 0);
    let mut h = harness(false, true, Root::Usable).await;
    h.connect().await;
    let (ch, channel) = h.open_session_channel(1);
    h.drain();
    for event in [
        ServerHandlerEvent::EnvRequest(ch, "LANG".into(), "C".into(), oneshot::channel().0),
        ServerHandlerEvent::RequestCharge(ch, budgets.charge(60).unwrap()),
        ServerHandlerEvent::RequestCharge(server_channel(2), budgets.charge(40).unwrap()),
    ] {
        h.session.handle_server_handler_event(event).await.unwrap();
    }
    assert_eq!(limit.used(), 60, "held for the open channel only");

    let mut waiting = Vec::new();
    for command in h.drain() {
        let RCCommand::Channel(id, operation) = command else {
            panic!("not for a channel: {command:?}");
        };
        crate::client::queue_channel_op(&mut waiting, id, operation);
    }
    assert!(
        matches!(
            waiting.as_slice(),
            [
                (env, ChannelOperation::RequestEnv(..)),
                (charge, ChannelOperation::RequestCharge(_)),
            ] if *env == channel && *charge == channel
        ),
        "{waiting:?}"
    );
    assert_eq!(limit.used(), 60, "still waiting for the target");
    crate::client::queue_channel_op(&mut waiting, channel, ChannelOperation::Close);
    assert_eq!(limit.used(), 0);
}

/// Stdin sent to an exec while an approval gate holds the session is not
/// dropped (#2065), and none of it reaches the target until the exec's recording
/// has started: it is then recorded and forwarded, once, whether or not
/// recording is required.
#[tokio::test]
async fn exec_input_during_an_approval_gate_is_recorded_before_it_is_forwarded() {
    for required in [true, false] {
        let (mut h, ch, channel) = Harness::gated(required).await;
        assert_eq!(h.exec_command(ch, "cat").await, Some(true));
        assert_eq!(h.parked(), 1);
        h.client_sends(ch, b"during-the-wait").await;

        let sent = h.drain();
        assert!(
            sent.iter()
                .any(|c| matches!(c, RCCommand::Channel(_, ChannelOperation::RequestExec(_)))),
            "required: {required}: the exec is queued: {sent:?}"
        );
        assert!(
            forwarded_input(&sent).is_empty(),
            "required: {required}: forwarded with no recording: {sent:?}"
        );

        h.gate_opens().await.unwrap();
        assert_eq!(
            forwarded_input(&h.drain()),
            [Some(b"during-the-wait".to_vec())],
            "required: {required}"
        );
        h.client_sends(ch, b"|after").await;
        assert_eq!(
            forwarded_input(&h.drain()),
            [Some(b"|after".to_vec())],
            "required: {required}"
        );
        assert_eq!(
            h.recorded(channel).await.0,
            b"during-the-wait|after",
            "required: {required}"
        );
        assert!(!h.closed(), "the session goes on");
    }
}

/// Keystrokes typed into a PTY shell while an approval gate holds the session
/// are held the same way: recorded, then forwarded.
#[tokio::test]
async fn shell_keystrokes_during_an_approval_gate_are_recorded_before_they_are_forwarded() {
    let (mut h, ch, channel) = Harness::gated(true).await;
    h.session.channels.get_mut(&channel).unwrap().mark_pty();
    assert_eq!(h.shell_request(ch).await, Some(true));
    h.client_sends(ch, b"stty -echo\n").await;
    h.client_sends(ch, b"cat secret\n").await;
    let sent = h.drain();
    assert!(
        forwarded_input(&sent).is_empty(),
        "forwarded with no recording: {sent:?}"
    );

    h.gate_opens().await.unwrap();
    assert_eq!(
        forwarded_input(&h.drain()),
        [
            Some(b"stty -echo\n".to_vec()),
            Some(b"cat secret\n".to_vec())
        ]
    );
    assert_eq!(h.recorded(channel).await.0, b"stty -echo\ncat secret\n");
}

/// What was held goes out in the order it came, behind the exec request, with
/// the EOF that ended it still at its end; the recording has every byte once, in
/// that order.
#[tokio::test]
async fn input_held_at_an_approval_gate_keeps_its_order() {
    let (mut h, ch, channel) = Harness::gated(true).await;
    // An EOF is only taken from an attached client.
    let _client = attach_client(&mut h.session).await;
    assert_eq!(h.exec_command(ch, "cat").await, Some(true));
    for piece in [&b"one,"[..], b"two,", b"three"] {
        h.client_sends(ch, piece).await;
    }
    h.client_ends_input(ch).await;
    let before = h.drain();
    assert!(
        before
            .iter()
            .any(|c| matches!(c, RCCommand::Channel(_, ChannelOperation::RequestExec(_)))),
        "{before:?}"
    );
    assert!(forwarded_input(&before).is_empty(), "{before:?}");

    h.gate_opens().await.unwrap();

    assert_eq!(
        forwarded_input(&h.drain()),
        [
            Some(b"one,".to_vec()),
            Some(b"two,".to_vec()),
            Some(b"three".to_vec()),
            None
        ]
    );
    assert_eq!(h.recorded(channel).await.0, b"one,two,three");
}

/// Recording is required and the parked recording cannot start when the gate
/// opens: nothing that was held is forwarded, then or later, and the session is
/// closed.
#[tokio::test]
async fn input_held_at_an_approval_gate_is_never_forwarded_without_its_recording() {
    let (mut h, ch, _) = Harness::gated(true).await;
    let _client = attach_client(&mut h.session).await;
    assert_eq!(h.exec_command(ch, "cat").await, Some(true));
    h.client_sends(ch, b"during-the-wait").await;
    h.client_ends_input(ch).await;
    h.break_root();

    assert!(h.gate_opens().await.is_err());
    h.client_sends(ch, b"after").await;

    let sent = h.drain();
    assert!(forwarded_input(&sent).is_empty(), "forwarded: {sent:?}");
    assert!(h.session.recording_refused);
    assert!(h.closed(), "the connection is closed");
}

/// Not required, and the parked recording cannot start: the session goes on
/// unrecorded and the held input is forwarded.
#[tokio::test]
async fn input_held_at_an_approval_gate_is_forwarded_when_recording_is_not_required() {
    let (mut h, ch, _) = Harness::gated(false).await;
    assert_eq!(h.exec_command(ch, "cat").await, Some(true));
    h.client_sends(ch, b"during-the-wait").await;
    h.break_root();

    h.gate_opens().await.unwrap();

    assert_eq!(
        forwarded_input(&h.drain()),
        [Some(b"during-the-wait".to_vec())]
    );
    assert!(!h.closed(), "the session goes on");
}

/// A channel closed while an approval gate holds the session: what was held for
/// it is dropped, none of it is forwarded, and its exec is not run once the
/// target connects.
#[tokio::test]
async fn a_channel_closed_at_an_approval_gate_forwards_and_runs_nothing() {
    for required in [true, false] {
        let (mut h, ch, _) = Harness::gated(required).await;
        // A close is only taken from an attached client.
        let _client = attach_client(&mut h.session).await;
        assert_eq!(h.exec_command(ch, "touch /tmp/ran").await, Some(true));
        h.client_sends(ch, b"during-the-wait").await;
        h.client_closes(ch).await;
        h.gate_opens().await.unwrap();

        let sent = h.drain();
        assert!(
            forwarded_input(&sent).is_empty(),
            "required: {required}: forwarded: {sent:?}"
        );
        // What the target connection replays once it is up.
        let mut replayed = vec![];
        for command in sent {
            if let RCCommand::Channel(channel, operation) = command {
                crate::client::queue_channel_op(&mut replayed, channel, operation);
            }
        }
        assert!(
            replayed.is_empty(),
            "required: {required}: replayed to the target: {replayed:?}"
        );
        assert!(!h.closed(), "the session goes on");
    }
}

/// A channel closed while an approval gate holds the session leaves no parked
/// recording behind: when the gate opens, none is started for it.
#[tokio::test]
async fn a_channel_closed_at_an_approval_gate_leaves_no_pending_recording() {
    for required in [true, false] {
        let (mut h, ch, _) = Harness::gated(required).await;
        let _client = attach_client(&mut h.session).await;
        assert_eq!(h.exec_command(ch, "cat").await, Some(true));
        assert_eq!(h.parked(), 1, "required: {required}");

        h.client_closes(ch).await;
        assert_eq!(h.parked(), 0, "required: {required}");

        h.gate_opens().await.unwrap();
        assert!(
            recording_files(&h.root).is_empty(),
            "required: {required}: no recording was started"
        );
        assert!(!h.closed(), "the session goes on");
    }
}

/// A reverse forward whose own connection setup record cannot be written (a full
/// disk), on a traffic recorder that was alive until then. Required: the setup
/// record is waited for, so the connection closes and no channel is opened to
/// the client. Otherwise the forward opens to the client.
#[tokio::test]
async fn a_reverse_forward_whose_setup_record_cannot_be_written_follows_the_setting() {
    for required in [true, false] {
        let mut h = harness(required, true, Root::Usable).await;
        h.connect().await;
        let _client = attach_client(&mut h.session).await;
        let first = Uuid::new_v4();
        h.session
            .handle_remote_event(RCEvent::ForwardedTcpIp(first, forwarded_tcpip(), None))
            .await
            .unwrap();
        // Its channel holds the traffic recorder the next one shares.
        assert!(h.session.channels.get(&first).is_some());
        assert!(fail_open_recording_files(&h.root) >= 1);

        let id = Uuid::new_v4();
        h.session
            .handle_remote_event(RCEvent::ForwardedTcpIp(id, forwarded_tcpip(), None))
            .await
            .unwrap();

        let opening = h.session.channels.get(&id).is_some();
        assert_eq!(opening, !required, "required: {required}: opened");
        assert_eq!(h.closed(), required, "required: {required}: closed");
        assert_eq!(h.session.recording_refused, required);
        h.assert_told(if required { FAILED } else { "" });
    }
}

/// Once the session is closed for its recording (by input or by output), later
/// client data does not reach the target, and neither later target output
/// (stdout or stderr) nor a forward the target opens reaches the client, though
/// the queued disconnect has not taken effect. The close also drops the client
/// handle; it is put back here, so this checks the refusal on its own.
#[tokio::test]
async fn nothing_passes_once_closed_for_a_failed_recording() {
    for by_input in [true, false] {
        let (mut h, ch) = recorded_shell(true).await;
        let channel = h.session.map_channel(ch).unwrap();
        if by_input {
            input_until_failure(&mut h, ch, true).await;
        } else {
            for _ in 0..1000 {
                let _ = h
                    .session
                    .handle_remote_event(RCEvent::Output(channel, Bytes::from_static(b"output")))
                    .await;
                if h.closed() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        assert!(h.closed() && h.session.recording_refused);
        h.drain();
        let _client = attach_client(&mut h.session).await;
        let queued = h.session.channel_writer.data_queued();

        h.client_sends(ch, b"after").await;
        let (tcp, socket) = (Uuid::new_v4(), Uuid::new_v4());
        for event in [
            RCEvent::Output(channel, Bytes::from_static(b"after")),
            RCEvent::ExtendedData {
                channel,
                data: Bytes::from_static(b"after"),
                ext: 1,
            },
            RCEvent::ForwardedTcpIp(tcp, forwarded_tcpip(), None),
            RCEvent::ForwardedStreamlocal(
                socket,
                crate::ForwardedStreamlocalParams {
                    socket_path: "/run/app.sock".into(),
                },
                None,
            ),
        ] {
            h.session.handle_remote_event(event).await.unwrap();
        }

        let sent = h.drain();
        assert!(!sent.iter().any(reaches_target), "{sent:?}");
        assert_eq!(
            h.session.channel_writer.data_queued(),
            queued,
            "reached the client"
        );
        for forward in [tcp, socket] {
            assert!(
                h.session.channels.get(&forward).is_none(),
                "a forward was opened to the client"
            );
        }
    }
}

/// A session that login protection alone refused (its address is blocked or its
/// user is locked) checked no guess, so it is not charged with a failed login
/// when it ends; a client retrying in a loop would otherwise extend the lock
/// while no key was ever looked at. An attempt that was checked stays charged
/// whatever is refused before or after it.
mod login_protection_refusals {
    use russh::keys::{Algorithm, PrivateKey};
    use warpgate_common::helpers::rng::get_crypto_rng;

    use super::*;

    async fn signing_in() -> Harness {
        let mut h = harness(false, false, Root::Usable).await;
        h.session.user_info = None;
        h
    }

    async fn fail(h: &Harness, username: &str, ip: &str) {
        h.session
            .services
            .login_protection
            .note_failed_login(
                ip.parse().unwrap(),
                username,
                crate::PROTOCOL_NAME,
                "password",
            )
            .await;
    }

    /// Ten failures from ten addresses lock the user without blocking any one
    /// address. Only a name that an account has can be locked.
    async fn lock(h: &Harness, username: &str) {
        warpgate_db_entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&h.session.services.db)
        .await
        .unwrap();
        for i in 1..=10 {
            fail(h, username, &format!("198.51.100.{i}")).await;
        }
        let locked = h
            .session
            .services
            .login_protection
            .check_user_locked(username)
            .await
            .unwrap();
        assert!(locked.is_some(), "ten failures lock {username}");
    }

    /// Offers a key that is not registered.
    async fn offer(h: &mut Harness, username: &str) {
        let key = PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone();
        let auth = h
            .session
            ._auth_publickey_offer(Secret::new(username.into()), key)
            .await;
        assert!(!matches!(auth, russh::server::Auth::Accept));
    }

    fn charged(h: &mut Harness) -> Option<String> {
        h.session.take_failed_probe().map(|(username, _)| username)
    }

    #[tokio::test]
    async fn a_session_from_a_blocked_address_adds_no_failed_attempt() {
        let mut h = signing_in().await;
        let ip = h.session.remote_address.ip();
        for _ in 0..5 {
            fail(&h, "bob", &ip.to_string()).await;
        }
        let blocked = h.session.services.login_protection.check_ip_blocked(&ip);
        assert!(blocked.await.unwrap().is_some(), "five failures block it");
        for _ in 0..3 {
            offer(&mut h, "alice").await;
        }
        assert_eq!(charged(&mut h), None);
    }

    #[tokio::test]
    async fn a_session_for_a_locked_user_adds_no_failed_attempt() {
        let mut h = signing_in().await;
        lock(&h, "alice").await;
        for _ in 0..3 {
            offer(&mut h, "alice").await;
        }
        assert_eq!(charged(&mut h), None);
    }

    #[tokio::test]
    async fn a_checked_probe_stays_charged_after_an_attempt_as_a_locked_user() {
        let mut h = signing_in().await;
        lock(&h, "bob").await;
        offer(&mut h, "alice").await;
        offer(&mut h, "bob").await;
        offer(&mut h, "bob").await;
        assert_eq!(charged(&mut h).as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn an_unlocked_name_checked_after_a_locked_one_adds_one_failed_attempt() {
        let mut h = signing_in().await;
        lock(&h, "bob").await;
        offer(&mut h, "bob").await;
        offer(&mut h, "alice").await;
        assert_eq!(charged(&mut h).as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn a_session_whose_keys_were_checked_and_refused_adds_one_failed_attempt() {
        let mut h = signing_in().await;
        for _ in 0..3 {
            offer(&mut h, "alice").await;
        }
        assert_eq!(charged(&mut h).as_deref(), Some("alice"));
        assert_eq!(charged(&mut h), None, "once");
    }
}

/// The step-up check of an open connection, and the `exempt_users` decision at
/// a real key sign-in.
mod step_up_window {
    use russh::keys::{Algorithm, HashAlg, PrivateKey};
    use sea_orm::{ConnectionTrait, EntityTrait};
    use warpgate_common::helpers::rng::get_crypto_rng;
    use warpgate_common::{StepUpExemptUser, StepUpIntervalConfig};
    use warpgate_core::auth::step_up::AuthenticatedKey;
    use warpgate_db_entities as entities;

    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    pub(super) fn new_key() -> PublicKey {
        PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    async fn set_step_up(h: &Harness, step_up: Option<StepUpIntervalConfig>) {
        h.session
            .services
            .config
            .lock()
            .await
            .store
            .step_up_interval = step_up;
    }

    fn interval(ssh: Duration) -> Option<StepUpIntervalConfig> {
        Some(StepUpIntervalConfig {
            ssh: Some(ssh),
            ..Default::default()
        })
    }

    /// A user who signs in to SSH with a key alone; returns the key's row.
    pub(super) async fn key_user(
        h: &Harness,
        username: &str,
        key: &PublicKey,
        last_sso_at: Option<OffsetDateTime>,
    ) -> Uuid {
        let user_id = UserId(Uuid::new_v4());
        entities::User::ActiveModel {
            id: Set(user_id),
            username: Set(username.into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({ "ssh": ["publickey"] })),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            provider: Set(None),
            creator_user_id: Set(None),
        }
        .insert(&h.session.services.db)
        .await
        .unwrap();
        let key_id = Uuid::new_v4();
        entities::PublicKeyCredential::ActiveModel {
            id: Set(key_id),
            user_id: Set(user_id),
            label: Set("test".into()),
            date_added: Set(None),
            last_used: Set(None),
            last_sso_at: Set(last_sso_at),
            openssh_public_key: Set(format!("{} {}", key.algorithm(), key.public_key_base64())),
        }
        .insert(&h.session.services.db)
        .await
        .unwrap();
        key_id
    }

    /// Tracks the connection by these rows, signed in with the keys they hold.
    async fn track_keys(h: &mut Harness, rows: &[Uuid]) {
        h.session.step_up.authenticated_pubkeys.clear();
        for row_id in rows {
            let row = entities::PublicKeyCredential::Entity::find_by_id(*row_id)
                .one(&h.session.services.db)
                .await
                .unwrap()
                .unwrap();
            let key = PublicKey::from_openssh(&row.openssh_public_key).unwrap();
            h.session
                .step_up
                .authenticated_pubkeys
                .push(AuthenticatedKey {
                    row_id: *row_id,
                    fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
                });
        }
        h.session.step_up.track_keys(rows);
    }

    /// An open connection signed in with a key whose last SSO was `ago`.
    async fn signed_in(ago: Duration) -> Harness {
        let mut h = harness(false, false, Root::Usable).await;
        let stamp = OffsetDateTime::now_utc() - ago;
        let key_id = key_user(&h, "alice", &new_key(), Some(stamp)).await;
        track_keys(&mut h, &[key_id]).await;
        h
    }

    #[tokio::test]
    async fn an_open_connection_closes_once_its_keys_window_has_ended() {
        let mut h = signed_in(HOUR * 2).await;
        set_step_up(&h, interval(HOUR * 3)).await;
        assert!(!h.session.enforce_step_up_window().await);
        assert!(!h.closed());
        let next = h.session.step_up.recheck_in().unwrap();
        assert!(next <= Duration::from_secs(10), "looked at again: {next:?}");

        // A reload that shortens the interval reaches the open connection.
        set_step_up(&h, interval(HOUR)).await;
        assert!(h.session.enforce_step_up_window().await);
        assert!(h.closed());
        assert_eq!(
            h.session.disconnect_description,
            "SSO step-up window expired; reconnect to sign in again"
        );
    }

    #[tokio::test]
    async fn step_up_switched_on_later_applies_to_an_open_connection() {
        let mut h = signed_in(HOUR * 2).await;
        assert!(!h.session.enforce_step_up_window().await);
        assert!(h.session.step_up.recheck_in().is_some(), "still watched");
        set_step_up(&h, interval(HOUR)).await;
        assert!(h.session.enforce_step_up_window().await);
        assert!(h.closed());
    }

    #[tokio::test]
    async fn every_key_of_the_sign_in_must_be_fresh() {
        let mut h = signed_in(HOUR * 2).await;
        set_step_up(&h, interval(HOUR)).await;
        let now = OffsetDateTime::now_utc();
        let fresh = key_user(&h, "bob", &new_key(), Some(now)).await;
        let never = key_user(&h, "carol", &new_key(), None).await;
        track_keys(&mut h, &[fresh]).await;
        assert!(!h.session.enforce_step_up_window().await);
        track_keys(&mut h, &[fresh, never]).await;
        assert!(h.session.enforce_step_up_window().await);
        assert!(h.closed());
    }

    /// The stamp of the key that is in the row now says nothing about the key
    /// the connection was opened with.
    #[tokio::test]
    async fn a_connection_closes_when_its_key_is_replaced_by_a_fresh_one() {
        let mut h = signed_in(Duration::ZERO).await;
        set_step_up(&h, interval(HOUR)).await;
        assert!(!h.session.enforce_step_up_window().await);

        let other = new_key();
        entities::PublicKeyCredential::Entity::update_many()
            .set(entities::PublicKeyCredential::ActiveModel {
                openssh_public_key: Set(other.to_openssh().unwrap()),
                last_sso_at: Set(Some(OffsetDateTime::now_utc())),
                ..Default::default()
            })
            .exec(&h.session.services.db)
            .await
            .unwrap();
        assert!(h.session.enforce_step_up_window().await);
        assert!(h.closed());
    }

    #[tokio::test]
    async fn stamps_that_cannot_be_read_close_the_connection_on_the_sixth_check() {
        let mut h = signed_in(Duration::ZERO).await;
        set_step_up(&h, interval(HOUR)).await;
        h.session
            .services
            .db
            .execute_unprepared("DROP TABLE credentials_public_key")
            .await
            .unwrap();
        for n in 1..=5 {
            assert!(!h.session.enforce_step_up_window().await, "check {n}");
            assert!(!h.closed(), "check {n}");
        }
        assert!(h.session.enforce_step_up_window().await);
        assert!(h.closed());
    }

    /// `alice` signs in with a never-stamped key while the entry lists `listed`.
    async fn exempt_sign_in(listed: &PublicKey, used: &PublicKey) -> (Harness, bool) {
        let mut h = harness(false, false, Root::Usable).await;
        h.session.user_info = None;
        key_user(&h, "alice", used, None).await;
        let entry = StepUpExemptUser {
            user: "alice".into(),
            keys: vec![public_key_fingerprint(&listed.public_key_bytes()).unwrap()],
            targets: None,
        };
        set_step_up(
            &h,
            Some(StepUpIntervalConfig {
                ssh: Some(HOUR),
                exempt_users: vec![entry],
                ..Default::default()
            }),
        )
        .await;
        let auth = h
            .session
            ._auth_publickey(Secret::new("alice".into()), used.clone())
            .await;
        (h, matches!(auth, russh::server::Auth::Accept))
    }

    #[tokio::test]
    async fn a_listed_key_signs_in_without_approval_until_it_is_no_longer_listed() {
        let key = new_key();
        let (mut h, accepted) = exempt_sign_in(&key, &key).await;
        assert!(accepted);
        assert!(!h.session.enforce_step_up_window().await);
        assert!(!h.closed());

        set_step_up(&h, interval(HOUR)).await;
        assert!(h.session.enforce_step_up_window().await);
        assert!(h.closed());
        assert_eq!(
            h.session.disconnect_description,
            "Session ended; reconnect to sign in again"
        );
    }

    #[tokio::test]
    async fn an_unlisted_key_of_a_listed_user_still_needs_approval() {
        let (h, accepted) = exempt_sign_in(&new_key(), &new_key()).await;
        assert!(!accepted);
        assert!(h.session.user_info.is_none());
        assert!(h.session.step_up.recheck_in().is_none());
    }
}

/// A sign-in that the connection's handle refuses at completion leaves the
/// session with no user and no identity, whatever the refusal was.
mod sign_in_completion {
    use sea_orm::{ConnectionTrait, EntityTrait};
    use warpgate_db_entities as entities;

    use super::*;

    /// A connection from 10.1.2.3 whose sign-in is about to complete.
    async fn signing_in() -> (Harness, AuthStateUserInfo) {
        let mut h = harness(false, false, Root::Usable).await;
        let user = h.session.user_info.take().unwrap();
        (h, user)
    }

    async fn set_ranges(h: &Harness, user: &AuthStateUserInfo, range: &str) {
        entities::User::ActiveModel {
            id: Set(user.id),
            allowed_ip_ranges: Set(serde_json::json!([range])),
            ..Default::default()
        }
        .update(&h.session.services.db)
        .await
        .unwrap();
    }

    async fn complete(h: &mut Harness, user: &AuthStateUserInfo) -> Result<(), WarpgateError> {
        let identity =
            AuthorizedIdentity::for_authenticated_session(user.clone(), crate::PROTOCOL_NAME);
        h.session
            .admit_user_sign_in(identity, user.clone(), None)
            .await
    }

    async fn handle_user(h: &Harness) -> Option<AuthStateUserInfo> {
        let handle = h.session.server_handle.lock().await;
        let state = handle.user_session_state().lock().await;
        state.user_info.clone()
    }

    async fn assert_not_signed_in(h: &Harness) {
        assert!(h.session.user_info.is_none(), "session user");
        assert!(h.session.authorized_identity.is_none(), "session identity");
        assert_eq!(handle_user(h).await, None, "handle user");
    }

    #[tokio::test]
    async fn a_sign_in_of_a_deleted_user_leaves_no_user_or_identity() {
        let (mut h, user) = signing_in().await;
        entities::User::Entity::delete_by_id(user.id)
            .exec(&h.session.services.db)
            .await
            .unwrap();

        let admitted = complete(&mut h, &user).await;

        assert!(
            matches!(admitted, Err(WarpgateError::UserNoLongerAdmitted)),
            "{admitted:?}"
        );
        assert_not_signed_in(&h).await;
    }

    #[tokio::test]
    async fn a_sign_in_outside_narrowed_ranges_leaves_no_user_or_identity() {
        let (mut h, user) = signing_in().await;
        set_ranges(&h, &user, "192.0.2.0/24").await;

        let admitted = complete(&mut h, &user).await;

        assert!(
            matches!(admitted, Err(WarpgateError::UserNoLongerAdmitted)),
            "{admitted:?}"
        );
        assert_not_signed_in(&h).await;
    }

    /// A failure that is not a refusal (here, the database cannot be written)
    /// leaves the session as unsigned-in as a refusal does.
    #[tokio::test]
    async fn a_sign_in_failing_at_the_handle_leaves_no_user_or_identity() {
        let (mut h, user) = signing_in().await;
        h.session
            .services
            .db
            .execute_unprepared("ALTER TABLE user_sessions RENAME TO away")
            .await
            .unwrap();

        let admitted = complete(&mut h, &user).await;

        assert!(
            matches!(&admitted, Err(error) if !matches!(error, WarpgateError::UserNoLongerAdmitted)),
            "{admitted:?}"
        );
        assert_not_signed_in(&h).await;
    }

    /// The ticket sign-in has no identity and calls the accept step itself; a
    /// refusal there leaves no user either.
    #[tokio::test]
    async fn a_refused_accept_step_leaves_no_user() {
        let (mut h, user) = signing_in().await;
        set_ranges(&h, &user, "192.0.2.0/24").await;

        let accepted = h.session._auth_accept(user, None).await;

        assert!(
            matches!(accepted, Err(WarpgateError::UserNoLongerAdmitted)),
            "{accepted:?}"
        );
        assert_not_signed_in(&h).await;
    }

    /// The other side: an admitted sign-in records both, so the tests above
    /// are not satisfied by a session that never records anything.
    #[tokio::test]
    async fn an_admitted_sign_in_records_the_user_and_the_identity() {
        let (mut h, user) = signing_in().await;
        set_ranges(&h, &user, "10.0.0.0/8").await;

        complete(&mut h, &user).await.unwrap();

        assert_eq!(h.session.user_info, Some(user.clone()));
        let identity = h.session.authorized_identity.as_ref();
        assert_eq!(identity.map(|i| i.user_info().clone()), Some(user.clone()));
        assert_eq!(handle_user(&h).await, Some(user));
    }
}

/// What the target is told about who is signed in, and that a client cannot
/// say it instead.
mod target_env {
    use super::*;

    impl Harness {
        async fn env_request(&mut self, ch: ServerChannelId, name: &str, value: &str) {
            let (reply, replied) = oneshot::channel();
            self.session
                .handle_server_handler_event(ServerHandlerEvent::EnvRequest(
                    ch,
                    name.into(),
                    value.into(),
                    reply,
                ))
                .await
                .unwrap();
            replied.await.unwrap();
        }
    }

    /// The variables requested on `channel` before its shell or command, in
    /// order. None may follow it.
    fn env_before_start(sent: &[RCCommand], channel: Uuid) -> Vec<(&str, &str)> {
        let on_channel: Vec<_> = sent
            .iter()
            .filter_map(|c| match c {
                RCCommand::Channel(id, op) if *id == channel => Some(op),
                _ => None,
            })
            .collect();
        let start = on_channel
            .iter()
            .position(|op| {
                matches!(
                    op,
                    ChannelOperation::RequestShell | ChannelOperation::RequestExec(_)
                )
            })
            .expect("a shell or command is requested");
        let env = |ops: &[&'_ ChannelOperation]| {
            ops.iter()
                .filter(|op| matches!(op, ChannelOperation::RequestEnv(..)))
                .count()
        };
        assert_eq!(env(&on_channel[start..]), 0, "{on_channel:?}");
        on_channel[..start]
            .iter()
            .filter_map(|op| match op {
                ChannelOperation::RequestEnv(name, value) => Some((name.as_str(), value.as_str())),
                _ => None,
            })
            .collect()
    }

    /// Each shell and command, on its own channel of one connection, is told
    /// the signed-in user. The client's claim to be someone else is dropped;
    /// its other variables pass.
    #[tokio::test]
    async fn every_shell_and_exec_gets_the_signed_in_user_not_the_clients_claim() {
        let mut h = harness(false, false, Root::Usable).await;
        h.connect().await;
        h.session.authentication_type = Some("user");
        let username = h.session.user_info.clone().unwrap().username;
        assert_ne!(username, "mallory");
        let expected = [
            ("LANG", "C"),
            ("WARPGATE_USERNAME", username.as_str()),
            ("WARPGATE_AUTHENTICATION_TYPE", "user"),
        ];

        for (n, shell) in [(1, true), (2, false), (3, true)] {
            let (ch, channel) = h.open_session_channel(n);
            h.env_request(ch, "WARPGATE_USERNAME", "mallory").await;
            h.env_request(ch, "WARPGATE_AUTHENTICATION_TYPE", "mallory")
                .await;
            h.env_request(ch, "LANG", "C").await;
            if shell {
                h.shell_request(ch).await;
            } else {
                h.exec_request(ch).await;
            }
            let sent = h.drain();
            assert_eq!(env_before_start(&sent, channel), expected);
            assert!(!format!("{sent:?}").contains("mallory"), "{sent:?}");
        }
    }

    /// A subsystem is sent no variables, and a client's claim does not reach
    /// the target there either.
    #[tokio::test]
    async fn a_subsystem_never_carries_the_clients_claim() {
        let mut h = harness(false, false, Root::Usable).await;
        h.connect().await;
        let (ch, _) = h.open_session_channel(1);
        h.env_request(ch, "WARPGATE_USERNAME", "mallory").await;
        assert!(h.subsystem_request(ch, "sftp").await);
        let sent = h.drain();
        assert_eq!(subsystems_sent(&sent), ["sftp"]);
        assert!(
            !sent
                .iter()
                .any(|c| matches!(c, RCCommand::Channel(_, ChannelOperation::RequestEnv(..)))),
            "{sent:?}"
        );
    }

    /// The target's own `env` follows Warpgate's variables, so an
    /// administrator's value for one of them is the one that holds.
    #[tokio::test]
    async fn the_targets_env_follows_warpgates_variables() {
        let mut h = harness(false, false, Root::Usable).await;
        h.connect_with_env(Some(HashMap::from([(
            "WARPGATE_USERNAME".to_owned(),
            "shared".to_owned(),
        )])))
        .await;
        h.session.authentication_type = Some("ticket");
        let username = h.session.user_info.clone().unwrap().username;
        let (ch, channel) = h.open_session_channel(1);
        h.shell_request(ch).await;
        let sent = h.drain();
        assert_eq!(
            env_before_start(&sent, channel),
            [
                ("WARPGATE_USERNAME", username.as_str()),
                ("WARPGATE_AUTHENTICATION_TYPE", "ticket"),
                ("WARPGATE_USERNAME", "shared"),
            ]
        );
    }

    /// A shell asked for while an administrator decides is queued with the
    /// user's name, so it has it once the gate opens.
    #[tokio::test]
    async fn a_shell_held_at_an_approval_gate_gets_the_signed_in_user() {
        let (mut h, ch, channel) = Harness::gated(false).await;
        let username = h.session.user_info.clone().unwrap().username;
        h.env_request(ch, "WARPGATE_USERNAME", "mallory").await;
        h.shell_request(ch).await;
        h.gate_opens().await.unwrap();
        let sent = h.drain();
        assert_eq!(
            env_before_start(&sent, channel),
            [("WARPGATE_USERNAME", username.as_str())]
        );
    }
}

/// An offered key is looked up for the account the name resolved to, in any
/// spelling, and for none once the name fits two.
#[tokio::test]
async fn an_offered_key_is_checked_for_the_one_account_of_that_name() {
    use step_up_window::{key_user, new_key};

    let mut h = harness(false, false, Root::Usable).await;
    h.session.user_info = None;
    let key = new_key();
    key_user(&h, "alice", &key, None).await;
    for name in ["alice", "ALICE"] {
        let auth = h
            .session
            ._auth_publickey_offer(Secret::new(name.into()), key.clone())
            .await;
        assert!(matches!(auth, russh::server::Auth::Accept), "{name}");
    }

    key_user(&h, "Alice", &new_key(), None).await;
    // Neither the sign-in in progress nor a new one goes on.
    for name in ["alice", "Alice"] {
        let auth = h
            .session
            ._auth_publickey_offer(Secret::new(name.into()), key.clone())
            .await;
        assert!(!matches!(auth, russh::server::Auth::Accept), "{name}");
    }
}

/// Stores an SSH target, with a role of the session's user if `allowed`.
async fn store_target(h: &Harness, name: &str, allowed: bool) -> TargetId {
    use warpgate_db_entities::{Role, Target, TargetRoleAssignment, UserRoleAssignment};

    let db = &h.session.services.db;
    let id = TargetId(Uuid::new_v4());
    Target::ActiveModel {
        id: Set(id),
        name: Set(name.into()),
        description: Set(String::new()),
        kind: Set(Target::TargetKind::Ssh),
        options: Set(serde_json::json!({"ssh": {
            "host": "target.invalid",
            "port": 22,
            "username": "u",
            "auth": {"kind": "publickey"},
        }})),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        ticket_max_uses: Set(None),
        require_approval: Set(false),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
    if allowed {
        let role_id = warpgate_common::RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(role_id),
            name: Set(format!("role-{role_id}")),
            description: Set(String::new()),
            is_default: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(id),
            role_id: Set(role_id),
        }
        .insert(db)
        .await
        .unwrap();
        UserRoleAssignment::ActiveModel {
            user_id: Set(h.session.user_info.as_ref().unwrap().id),
            role_id: Set(role_id),
            granted_at: Set(Some(OffsetDateTime::now_utc())),
            expires_at: Set(None),
            revoked_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
    }
    id
}

/// The audit entries of targets refused to this session.
fn audited_refusals(h: &Harness) -> Vec<HashMap<&'static str, String>> {
    let session = h.session.id.to_string();
    log_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|values| {
            values.get("_type").map(String::as_str) == Some("TargetAccessRefused1")
                && values.get("session_id") == Some(&session)
        })
        .cloned()
        .collect()
}

fn assert_audited(h: &Harness, target_id: TargetId, target_name: &str) {
    let refused = audited_refusals(h);
    assert_eq!(refused.len(), 1, "{refused:?}");
    let user = h.session.user_info.as_ref().unwrap();
    for (field, value) in [
        ("client_ip", "10.1.2.3".to_owned()),
        ("user_id", user.id.to_string()),
        ("username", user.username.clone()),
        ("target_id", target_id.to_string()),
        ("target_name", target_name.to_owned()),
        ("protocol", "SSH".to_owned()),
    ] {
        assert_eq!(refused[0].get(field), Some(&value), "{field}");
    }
}

/// A sign-in that names a target the user may not use is audited, once for
/// the connection's tries. An unknown name and an allowed target are not.
#[tokio::test]
async fn a_target_refused_at_sign_in_is_audited() {
    let mut h = harness(false, false, Root::Usable).await;
    let user = h.session.user_info.clone().unwrap();
    warpgate_db_entities::PasswordCredential::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(user.id),
        argon_hash: Set(warpgate_common::helpers::hash::hash_password("pass")),
    }
    .insert(&h.session.services.db)
    .await
    .unwrap();
    let hidden = store_target(&h, "hidden", false).await;
    store_target(&h, "open", true).await;
    let sign_in = async |h: &mut Harness, target: &str| {
        let selector = AuthSelector::User {
            username: user.username.clone(),
            target_name: target.into(),
        };
        let password = AuthCredential::Password(Secret::new("pass".into()));
        h.session
            .try_auth_eager(&selector, Some(password))
            .await
            .unwrap()
    };

    let result = sign_in(&mut h, "no-such-target").await;
    assert!(matches!(result, AuthResult::Rejected));
    assert!(audited_refusals(&h).is_empty());

    for _ in 0..2 {
        let result = sign_in(&mut h, "hidden").await;
        assert!(matches!(result, AuthResult::Rejected));
    }
    assert_audited(&h, hidden, "hidden");

    let result = sign_in(&mut h, "open").await;
    assert!(matches!(result, AuthResult::Accepted { .. }));
    assert_eq!(audited_refusals(&h).len(), 1);
}

/// A target chosen in the menu that the user may no longer use is audited; one
/// that no longer exists is not.
#[tokio::test]
async fn a_target_refused_in_the_menu_is_audited() {
    for exists in [true, false] {
        let mut h = harness(false, false, Root::Usable).await;
        let target_id = if exists {
            store_target(&h, "hidden", false).await
        } else {
            TargetId(Uuid::new_v4())
        };
        h.session.authorized_identity = Some(AuthorizedIdentity::for_authenticated_session(
            h.session.user_info.clone().unwrap(),
            Protocol::Ssh,
        ));
        h.session.target = TargetSelection::Menu;
        h.session
            .handle_menu_event(MenuEvent::Selected(target_id))
            .await
            .unwrap();
        assert!(h.closed(), "the connection is closed");
        if exists {
            assert_audited(&h, target_id, "hidden");
        } else {
            assert!(audited_refusals(&h).is_empty());
        }
    }
}
