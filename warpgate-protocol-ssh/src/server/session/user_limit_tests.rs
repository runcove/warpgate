//! What one user's connections may hold, over the whole way: real SSH clients
//! signed in to the real server code, which connects to a real SSH target.
//! Only the target's programs and the clients' reading are the tests' own.
//!
//! What is held is measured from outside: what the clients and the target
//! have sent, less what has arrived at the other end.

use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU32, AtomicUsize};

use russh::client::Handle;
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg};
use russh::server::Auth;
use russh::{ChannelMsg, ChannelOpenFailure};
use sea_orm::{ActiveModelTrait, IntoActiveModel, Set};
use time::OffsetDateTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use warpgate_common::helpers::hash::hash_secret;
use warpgate_common::helpers::rng::get_crypto_rng;
use warpgate_common::{
    GlobalParams, RoleId, SSHTargetAuth, SshCryptoLevel, SshTargetPasswordAuth, TargetId,
    TargetOptions, UserId,
};
use warpgate_core::recordings::test_support::log_events;
use warpgate_db_entities::Parameters::{
    ConfigMigrationValues, SshHostKeyVerificationMode, set_config_migration_values,
};
use warpgate_db_entities::Target::TargetKind;
use warpgate_db_entities::{
    Parameters, PublicKeyCredential, Role, Target, TargetRoleAssignment, Ticket, User,
    UserRoleAssignment,
};
use warpgate_db_migrations::migrate_database;

use super::recording_tests::services;
use super::*;
use crate::connection_memory::{CONNECTION_COST, USER_MEMORY_LIMIT, UserMemory};
use crate::input_budget::Share;
use crate::server::{MAX_CHANNELS_PER_CONNECTION, RusshConfigInit, handle_connection};

mod accepted_host_keys;
mod channel_ends;
mod target_side;
mod terminals;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const PATIENCE: Duration = Duration::from_secs(120);
/// Small, so that what a sender has under way hardly counts.
const CHUNK: usize = 4 * KIB;

/// Bytes counted at one end of the way.
#[derive(Default)]
struct Traffic {
    sent: AtomicUsize,
    received: AtomicUsize,
}

impl Traffic {
    fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }

    fn received(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }
}

/// What the target and the clients share with the test.
#[derive(Clone)]
struct World {
    target: Arc<Traffic>,
    clients: Arc<Traffic>,
    /// While set, no one reads the channels that flow; everyone still sends.
    stalled: Arc<watch::Sender<bool>>,
    /// While set, the target ends every flowing channel.
    ended: Arc<watch::Sender<bool>>,
    /// While set, the target answers no new connection.
    silent: Arc<watch::Sender<bool>>,
    /// What has arrived at the target's shells; `None` while there is none.
    typed: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    /// What the target's program reports.
    reports: Arc<watch::Sender<Vec<String>>>,
    /// How many channels were closed towards the target.
    closed: Arc<watch::Sender<usize>>,
    /// The largest packet the target takes on a channel, for new connections.
    packet: Arc<AtomicU32>,
    /// How many times somebody has signed in at the target.
    logins: Arc<AtomicUsize>,
}

/// What OpenSSH takes on a session.
const PACKET: u32 = 32 * KIB as u32;

impl World {
    fn new() -> Self {
        Self {
            target: Arc::default(),
            clients: Arc::default(),
            stalled: Arc::new(watch::channel(false).0),
            ended: Arc::new(watch::channel(false).0),
            silent: Arc::new(watch::channel(false).0),
            typed: Arc::default(),
            reports: Arc::default(),
            closed: Arc::default(),
            packet: Arc::new(AtomicU32::new(PACKET)),
            logins: Arc::default(),
        }
    }

    fn report(&self, line: String) {
        self.reports.send_modify(|reports| reports.push(line));
    }

    /// Waits until the target has reported `line`.
    async fn reported(&self, line: &str) {
        let mut reports = self.reports.subscribe();
        let reported = reports.wait_for(|reports| reports.iter().any(|r| r == line));
        within(line, reported).await.unwrap();
    }

    /// Waits until `count` channels were closed towards the target.
    async fn closed(&self, count: usize) {
        let mut closed = self.closed.subscribe();
        let closed = closed.wait_for(|closed| *closed == count);
        within(
            &format!("{count} channels are closed at the target"),
            closed,
        )
        .await
        .unwrap();
    }

    fn typed(&self) -> Option<Vec<u8>> {
        self.typed.lock().unwrap().clone()
    }

    /// The bytes between the ends, both ways together.
    fn held(&self) -> usize {
        (self.clients.sent() + self.target.sent())
            .saturating_sub(self.clients.received() + self.target.received())
    }

    /// Waits until nothing has moved for a while.
    async fn settle(&self) {
        let mut before = (0, 0);
        loop {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let now = (
                self.clients.sent() + self.target.sent(),
                self.clients.received() + self.target.received(),
            );
            if now == before {
                return;
            }
            before = now;
        }
    }
}

/// Reads and drops what arrives, while not stalled, until the channel ends.
async fn drain(mut read: russh::ChannelReadHalf, mut stalled: watch::Receiver<bool>) {
    loop {
        if stalled.wait_for(|stalled| !stalled).await.is_err() {
            return;
        }
        tokio::select! {
            message = read.wait() => if message.is_none() { return },
            _ = stalled.changed() => {}
        }
    }
}

/// Sends for as long as the channel takes it.
async fn flood<S>(write: russh::ChannelWriteHalf<S>, traffic: Arc<Traffic>)
where
    S: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    let chunk = Bytes::from(vec![7; CHUNK]);
    while write.data_bytes(chunk.clone()).await.is_ok() {
        traffic.sent.fetch_add(CHUNK, Ordering::SeqCst);
    }
}

struct TargetServer {
    world: World,
    channels: HashMap<ChannelId, russh::Channel<russh::server::Msg>>,
    shell: Option<ChannelId>,
}

impl russh::server::Handler for TargetServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        self.world.logins.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.world.logins.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    /// Runs `path` as a program at once: the client need not ask for one.
    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        path: &str,
        reply: russh::server::ChannelOpenHandle,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        target_side::run(
            path.as_bytes(),
            channel,
            session.handle(),
            self.world.clone(),
        );
        Ok(())
    }

    /// For "call-back", opens a forwarded connection at once, greets, and
    /// reports what became of it.
    async fn tcpip_forward(
        &mut self,
        address: &str,
        _: &mut u32,
        session: &mut russh::server::Session,
    ) -> Result<bool, Self::Error> {
        if address == "call-back" {
            let (handle, world) = (session.handle(), self.world.clone());
            tokio::spawn(async move {
                let opened = handle
                    .channel_open_forwarded_tcpip("localhost", 80, "10.0.0.1", 1234)
                    .await;
                let Ok(mut channel) = opened else {
                    return world.report("refused".into());
                };
                let _ = channel.data(&b"hello"[..]).await;
                while channel.wait().await.is_some() {}
                world.report("closed".into());
            });
        }
        Ok(true)
    }

    async fn channel_close(
        &mut self,
        _: ChannelId,
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.world.closed.send_modify(|closed| *closed += 1);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: russh::server::ChannelOpenHandle,
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        // As a jump host to another target of the test.
        if host == "127.0.0.1" {
            let port = u16::try_from(port).unwrap();
            tokio::spawn(async move {
                let mut next = TcpStream::connect(("127.0.0.1", port)).await?;
                tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut next).await
            });
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.shell = Some(id);
        *self.world.typed.lock().unwrap() = Some(Vec::new());
        session.channel_success(id)
    }

    async fn data(
        &mut self,
        id: ChannelId,
        data: &[u8],
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        if self.shell == Some(id)
            && let Some(typed) = self.world.typed.lock().unwrap().as_mut()
        {
            typed.extend_from_slice(data);
        }
        self.world
            .target
            .received
            .fetch_add(data.len(), Ordering::SeqCst);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let Some(channel) = self.channels.remove(&id) else {
            return Ok(());
        };
        session.channel_success(id)?;
        let world = self.world.clone();
        match command {
            // Sends and reads all it can.
            b"flow" => {
                let (read, write) = channel.split();
                let mut ended = world.ended.subscribe();
                tokio::spawn(async move {
                    tokio::select! {
                        () = async {
                            tokio::join!(
                                drain(read, world.stalled.subscribe()),
                                flood(write, world.target.clone()),
                            );
                        } => {}
                        _ = ended.wait_for(|ended| *ended) => {}
                    }
                });
                let handle = session.handle();
                let mut ended = self.world.ended.subscribe();
                tokio::spawn(async move {
                    if ended.wait_for(|ended| *ended).await.is_ok() {
                        let _ = handle.close(id).await;
                    }
                });
            }
            // Sends back what it reads, as `cat`.
            b"echo" => {
                tokio::spawn(async move {
                    let (mut read, write) = channel.split();
                    while let Some(message) = read.wait().await {
                        match message {
                            ChannelMsg::Data { data } => {
                                let len = data.len();
                                write.data_bytes(data).await?;
                                world.target.sent.fetch_add(len, Ordering::SeqCst);
                            }
                            ChannelMsg::Eof => break,
                            _ => {}
                        }
                    }
                    write.exit_status(0).await?;
                    write.close().await
                });
            }
            // Opens a forwarded connection, and says whether it could.
            b"forward" => {
                let handle = session.handle();
                tokio::spawn(async move {
                    let opened = handle
                        .channel_open_forwarded_tcpip("localhost", 80, "10.0.0.1", 1234)
                        .await;
                    let answer: &[u8] = if opened.is_ok() {
                        b"opened"
                    } else {
                        b"refused"
                    };
                    channel.data(answer).await?;
                    channel.close().await
                });
            }
            _ => target_side::run(command, channel, session.handle(), world),
        }
        Ok(())
    }
}

/// A node with two users and a target both may use.
struct Node {
    services: Services,
    keys: Arc<RusshConfigInit>,
    world: World,
    target: TargetSSHOptions,
    users: Vec<(String, UserId, Arc<PrivateKey>)>,
    target_id: TargetId,
    _dir: tempfile::TempDir,
}

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()
}

impl Node {
    async fn start() -> Self {
        Self::start_with(SshHostKeyVerificationMode::Ignore).await
    }

    async fn start_with(host_keys: SshHostKeyVerificationMode) -> Self {
        log_events();
        let dir = tempfile::tempdir().unwrap();
        let params = GlobalParams::new(dir.path().join("warpgate.yaml"), false).unwrap();
        set_config_migration_values(ConfigMigrationValues::default());
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let mut parameters = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        parameters.ssh_host_key_verification = Set(host_keys);
        parameters.recordings_enable = Set(false);
        parameters.update(&db).await.unwrap();

        let world = World::new();
        let port = start_target(world.clone()).await;

        let (role, target) = (RoleId(Uuid::new_v4()), TargetId(Uuid::new_v4()));
        Role::ActiveModel {
            id: Set(role),
            name: Set("ops".into()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let options = TargetSSHOptions {
            host: "127.0.0.1".into(),
            port,
            username: "root".into(),
            crypto_level: SshCryptoLevel::Modern,
            auth: SSHTargetAuth::Password(SshTargetPasswordAuth {
                password: "unused".parse().unwrap(),
            }),
            jump_host: None,
            env: None,
        };
        Target::ActiveModel {
            id: Set(target),
            name: Set("box".into()),
            description: Set(String::new()),
            kind: Set(TargetKind::Ssh),
            options: Set(serde_json::to_value(TargetOptions::Ssh(options.clone())).unwrap()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target),
            role_id: Set(role),
        }
        .insert(&db)
        .await
        .unwrap();
        let mut users = Vec::new();
        for _ in 0..2 {
            let id = UserId(Uuid::new_v4());
            let name = format!("user-{id}");
            User::ActiveModel {
                id: Set(id),
                username: Set(name.clone()),
                description: Set(String::new()),
                credential_policy: Set(serde_json::json!({})),
                allowed_ip_ranges: Set(serde_json::Value::Null),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            // A key, not a password: a debug build takes long to hash one.
            let key = random_key();
            PublicKeyCredential::ActiveModel {
                id: Set(Uuid::new_v4()),
                user_id: Set(id),
                label: Set(String::new()),
                openssh_public_key: Set(key.public_key().to_openssh().unwrap()),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            UserRoleAssignment::Entity::idempotent_grant(&db, id, role, None)
                .await
                .unwrap();
            users.push((name, id, Arc::new(key)));
        }
        Self {
            services: services(&db, params).await,
            keys: Arc::new(RusshConfigInit {
                keys: vec![random_key()],
            }),
            world,
            target: options,
            users,
            target_id: target,
            _dir: dir,
        }
    }

    /// The way to the target, straight from this node.
    fn chain(&self) -> Vec<ResolvedSshChainHost> {
        vec![ResolvedSshChainHost {
            id: self.target_id,
            name: "box".into(),
            ssh_options: self.target.clone(),
            limited_creator: None,
        }]
    }

    /// The user's budget, for as long as the test holds it.
    fn memory(&self, user: usize) -> Arc<UserMemory> {
        let (name, id, _) = &self.users[user];
        NODE_MEMORY.of(MemoryHolder::User(*id), name)
    }

    /// Signs `user` in, with a connection of its own.
    async fn connect(&self, user: usize) -> Client {
        self.connect_as(format!("{}:box", self.users[user].0), user)
            .await
    }

    /// Signs in with a new ticket for `user`.
    async fn connect_with_ticket(&self, user: usize) -> Client {
        let ticket = self.ticket(user, None).await;
        self.connect_as(ticket, user).await
    }

    /// A new ticket for `user`, as the name to sign in with.
    async fn ticket(&self, user: usize, uses_left: Option<i16>) -> String {
        let (id, secret) = (Uuid::new_v4(), Uuid::new_v4().to_string());
        Ticket::ActiveModel {
            id: Set(id),
            secret_hash: Set(hash_secret(&secret)),
            user_id: Set(self.users[user].1),
            description: Set(String::new()),
            target_id: Set(self.target_id),
            uses_left: Set(uses_left),
            origin: Set(Ticket::TicketOrigin::AdminIssued),
            expiry: Set(None),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(&self.services.db)
        .await
        .unwrap();
        format!("ticket-{secret}")
    }

    async fn connect_as(&self, name: String, user: usize) -> Client {
        self.connect_with(name, user, PACKET).await
    }

    /// Signs in as `name`, with the key of `user`; the client takes packets of
    /// up to `packet` bytes on its channels.
    async fn connect_with(&self, name: String, user: usize, packet: u32) -> Client {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let socket = std::net::TcpStream::from(stream.as_fd().try_clone_to_owned().unwrap());
        let (server_stream, address) = listener.accept().await.unwrap();
        tokio::spawn(handle_connection(
            self.services.clone(),
            self.keys.clone(),
            server_stream,
            address,
            PreAuth::for_test(),
        ));
        let mut config = russh::client::Config::default();
        config.window_size = 64 * KIB as u32;
        config.maximum_packet_size = packet;
        let (forwarded_tx, forwarded) = tokio::sync::mpsc::unbounded_channel();
        let farewell = Arc::new(std::sync::Mutex::new(None));
        let mut handle = russh::client::connect_stream(
            Arc::new(config),
            stream,
            ClientSide {
                traffic: self.world.clients.clone(),
                forwarded: forwarded_tx,
                farewell: farewell.clone(),
            },
        )
        .await
        .unwrap();
        let key = self.users[user].2.clone();
        assert!(
            handle
                .authenticate_publickey(name, PrivateKeyWithHashAlg::new(key, None))
                .await
                .unwrap()
                .success()
        );
        Client {
            handle,
            socket,
            world: self.world.clone(),
            forwarded,
            farewell,
        }
    }

    /// How often `user` was logged as refused.
    fn refusals(&self, user: usize) -> usize {
        log_events()
            .lock()
            .unwrap()
            .iter()
            .filter(|values| {
                values.get("user") == Some(&self.users[user].0)
                    && values
                        .get("message")
                        .is_some_and(|m| m.starts_with("Refusing new SSH channels"))
            })
            .count()
    }
}

async fn start_target(world: World) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = random_key();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let server = TargetServer {
                world: world.clone(),
                channels: HashMap::new(),
                shell: None,
            };
            let mut config = russh::server::Config::default();
            config.keys = vec![key.clone()];
            config.window_size = 64 * KIB as u32;
            config.maximum_packet_size = world.packet.load(Ordering::SeqCst);
            let config = Arc::new(config);
            let mut silent = world.silent.subscribe();
            tokio::spawn(async move {
                if silent.wait_for(|silent| !silent).await.is_err() {
                    return;
                }
                if let Ok(session) = russh::server::run_stream(config, stream, server).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

struct ClientSide {
    traffic: Arc<Traffic>,
    forwarded: tokio::sync::mpsc::UnboundedSender<russh::Channel<russh::client::Msg>>,
    farewell: Farewell,
}

/// What the server said when it closed the connection.
type Farewell = Arc<std::sync::Mutex<Option<String>>>;

impl russh::client::Handler for ClientSide {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn disconnected(
        &mut self,
        reason: russh::client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        match reason {
            russh::client::DisconnectReason::ReceivedDisconnect(info) => {
                *self.farewell.lock().unwrap() = Some(info.message);
                Ok(())
            }
            russh::client::DisconnectReason::Error(error) => Err(error),
        }
    }

    async fn data(
        &mut self,
        _: ChannelId,
        data: &[u8],
        _: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.traffic
            .received
            .fetch_add(data.len(), Ordering::SeqCst);
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: russh::client::ChannelOpenHandle,
        _: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        let _ = self.forwarded.send(channel);
        Ok(())
    }
}

struct Client {
    handle: Handle<ClientSide>,
    /// To cut the connection from underneath.
    socket: std::net::TcpStream,
    world: World,
    forwarded: UnboundedReceiver<russh::Channel<russh::client::Msg>>,
    farewell: Farewell,
}

type ClientChannel = russh::Channel<russh::client::Msg>;

impl Client {
    fn vanish(&self) {
        // Fails when the connection has ended already.
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }

    /// Waits until the server has handled all that was sent.
    async fn handled(&self) {
        within("the server handles it", self.handle.send_ping())
            .await
            .unwrap();
    }

    /// A channel with a terminal and a shell.
    async fn terminal(&self) -> ClientChannel {
        self.terminal_of(80, 24).await
    }

    async fn terminal_of(&self, cols: u32, rows: u32) -> ClientChannel {
        let channel = self.open().await.unwrap();
        channel
            .request_pty(true, "xterm", cols, rows, 0, 0, &[])
            .await
            .unwrap();
        channel.request_shell(false).await.unwrap();
        self.handled().await;
        channel
    }

    async fn open(&self) -> Result<ClientChannel, russh::Error> {
        tokio::time::timeout(PATIENCE, self.handle.channel_open_session())
            .await
            .expect("the open was not answered")
    }

    async fn run(&self, command: &str) -> Result<ClientChannel, russh::Error> {
        let channel = self.open().await?;
        channel.exec(false, command).await?;
        Ok(channel)
    }

    /// Runs "flow": both ends send all they can. Cancelling the token closes
    /// the channel.
    async fn flow(&self) -> Result<CancellationToken, russh::Error> {
        let (read, write) = self.run("flow").await?.split();
        let close = CancellationToken::new();
        let world = self.world.clone();
        let write = Arc::new(write);
        tokio::spawn({
            let close = close.clone();
            async move {
                let chunk = Bytes::from(vec![7; CHUNK]);
                let send = async {
                    while write.data_bytes(chunk.clone()).await.is_ok() {
                        world.clients.sent.fetch_add(CHUNK, Ordering::SeqCst);
                    }
                };
                tokio::select! {
                    () = close.cancelled() => {}
                    _ = async { tokio::join!(drain(read, world.stalled.subscribe()), send) } => {}
                }
                let _ = write.close().await;
            }
        });
        Ok(close)
    }

    /// Sends `len` bytes through "echo" on `channel`, and checks what returns.
    async fn echo(&self, channel: ClientChannel, len: usize) {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let (mut read, write) = channel.split();
        let world = self.world.clone();
        let sender = tokio::spawn({
            let data = Bytes::from(data.clone());
            async move {
                write.data_bytes(data).await.unwrap();
                world.clients.sent.fetch_add(len, Ordering::SeqCst);
                write.eof().await.unwrap();
                write
            }
        });
        let mut back = Vec::with_capacity(len);
        let mut status = None;
        tokio::time::timeout(PATIENCE, async {
            while let Some(message) = read.wait().await {
                match message {
                    ChannelMsg::Data { data } => back.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                    _ => {}
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("only {} of {len} bytes came back", back.len()));
        assert!(back == data, "what came back differs from what was sent");
        assert_eq!(status, Some(0), "the exit status arrived");
        sender.await.unwrap();
    }
}

fn is_shortage(result: &Result<impl Sized, russh::Error>) -> bool {
    matches!(
        result,
        Err(russh::Error::ChannelOpenFailure(
            ChannelOpenFailure::ResourceShortage
        ))
    )
}

/// For what takes no time unless something is stuck.
async fn within<T>(what: &str, done: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), done)
        .await
        .unwrap_or_else(|_| panic!("never happened: {what}"))
}

async fn wait_until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(PATIENCE, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never happened: {what}"));
}

/// Waits until what the windows take is more than `enough`, for as long as it grows. On a
/// busy machine that takes minutes: they only grow as fast as data gets through.
async fn until_windows_hold(enough: usize, held: impl Fn() -> usize) {
    let mut most = 0;
    while most <= enough {
        let before = most;
        tokio::time::timeout(PATIENCE, async {
            while held() <= before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the windows stopped growing at {before} bytes"));
        most = held().max(before);
    }
}

/// Takes all that is free of the share's budget.
fn take_all(share: &mut Share) {
    for step in [1024, 1] {
        while share.resize(share.amount() + step) {}
    }
}

/// The process's memory in use, for the test's output.
fn resident() -> usize {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split(' ').nth(1)?.parse::<usize>().ok())
        .unwrap_or(0)
        * 4
        * KIB
}

/// One user opens all the connections and channels they can, to targets that
/// first read, so that every window grows, and then stop, as do the clients,
/// while both go on sending. What the node holds stays within the limit;
/// another open is refused, and logged once; another user notices nothing;
/// ending one connection makes room again, and ending all returns everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_users_connections_stay_within_the_limit() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let world = &node.world;
    let idle = resident();
    // Half of it is taken from the start, only to keep the test short.
    let taken = memory.budgets().0.take(USER_MEMORY_LIMIT / 2).unwrap();

    // No one reads until all of these are open: it is quicker.
    world.stalled.send_replace(true);
    let mut clients = Vec::new();
    let mut channels = 0;
    for _ in 0..3 {
        let client = node.connect(0).await;
        for _ in 0..8 {
            client.flow().await.unwrap();
            channels += 1;
        }
        clients.push(client);
    }
    world.stalled.send_replace(false);
    until_windows_hold(50 * MIB, || memory.used().1).await;
    world.stalled.send_replace(true);

    // As many more as there is room for, from the first refusal on.
    let refused = 'full: loop {
        let client = node.connect(0).await;
        for _ in 0..MAX_CHANNELS_PER_CONNECTION {
            match client.flow().await {
                Ok(_) => channels += 1,
                refused => {
                    clients.push(client);
                    break 'full refused;
                }
            }
        }
        clients.push(client);
    };
    assert!(is_shortage(&refused), "{:?}", refused.err());
    world.settle().await;

    let (held, (counted, windows)) = (world.held() + taken.amount(), memory.used());
    println!(
        "{} connections, {channels} channels: {held} bytes held, {counted} counted \
         ({windows} for grown windows); resident {} MiB, {} MiB before",
        clients.len(),
        resident() / MIB,
        idle / MIB,
    );
    let under_way = 2 * channels * CHUNK;
    assert!(held + under_way <= counted, "more is held than counted");
    assert!(counted <= USER_MEMORY_LIMIT);
    assert!(
        held > USER_MEMORY_LIMIT * 5 / 8,
        "only {held} bytes were held"
    );

    let last = clients.last().unwrap();
    for _ in 0..20 {
        assert!(is_shortage(&last.open().await));
    }
    assert_eq!(node.refusals(0), 1, "refusals are logged once");

    // The other user has all of their own budget.
    let other = node.connect(1).await;
    let channel = other.run("echo").await.unwrap();
    other.echo(channel, 4 * MIB).await;
    assert_eq!(node.refusals(1), 0);

    // One connection ends: there is room again.
    let ended = clients.remove(0);
    ended
        .handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    drop(ended);
    wait_until("its memory came back", || {
        memory.used().0 < counted - CONNECTION_COST
    })
    .await;
    clients.last().unwrap().open().await.expect("there is room");

    for client in &clients {
        client.vanish();
    }
    drop(taken);
    wait_until("everything came back", || memory.used() == (0, 0)).await;
}

/// With all of the user's budget taken by others, a channel that is open
/// finishes its upload and its download and hears how its program ended, and
/// the channels the target opens are refused like the client's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_channel_goes_on_while_the_budget_is_used_up() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let mut client = node.connect(0).await;
    client.handle.tcpip_forward("localhost", 80).await.unwrap();
    let echo = client.open().await.unwrap();
    let forward = client.open().await.unwrap();

    let (total, windows) = memory.budgets();
    let mut others = vec![windows.share(), total.share()];
    others.iter_mut().for_each(take_all);

    // Their first requests are paid for by their opens.
    echo.exec(false, "echo").await.unwrap();
    client.echo(echo, 8 * MIB).await;
    assert_eq!(windows.used(), others[0].amount(), "no window grew");

    let answer = |mut channel: ClientChannel| async move {
        let mut answer = Vec::new();
        while let Some(message) = channel.wait().await {
            if let ChannelMsg::Data { data } = message {
                answer.extend_from_slice(&data);
            }
        }
        String::from_utf8(answer).unwrap()
    };
    // The echo's place is free again: taken by the others too.
    take_all(&mut others[1]);
    assert!(is_shortage(&client.open().await));
    forward.exec(false, "forward").await.unwrap();
    assert_eq!(answer(forward).await, "refused");
    assert!(client.forwarded.try_recv().is_err());

    drop(others);
    let forward = client.run("forward").await.unwrap();
    assert_eq!(answer(forward).await, "opened");
    let forwarded = tokio::time::timeout(PATIENCE, client.forwarded.recv()).await;
    assert!(forwarded.unwrap().is_some(), "the client was asked");
    let echo = client.run("echo").await.unwrap();
    client.echo(echo, MIB).await;
}

/// However a channel or its connection ends, with input and output held both
/// ways, all it took comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everything_comes_back_however_it_ends() {
    #[derive(Debug, Clone, Copy)]
    enum End {
        ClientClosesChannels,
        TargetClosesChannels,
        ClientDisconnects,
        ClientVanishes,
        SessionIsClosed,
    }
    let node = Node::start().await;
    let memory = node.memory(0);
    let world = &node.world;
    for end in [
        End::ClientClosesChannels,
        End::TargetClosesChannels,
        End::ClientDisconnects,
        End::ClientVanishes,
        End::SessionIsClosed,
    ] {
        world.stalled.send_replace(false);
        world.ended.send_replace(false);
        let client = node.connect(0).await;
        let mut channels = Vec::new();
        for _ in 0..4 {
            channels.push(client.flow().await.unwrap());
        }
        until_windows_hold(4 * MIB, || memory.used().1).await;
        world.stalled.send_replace(true);
        world.settle().await;

        let connection = match end {
            End::ClientClosesChannels => {
                // The input sent before is still the target's, and counts
                // until the target takes it.
                channels.iter().for_each(CancellationToken::cancel);
                world.stalled.send_replace(false);
                CONNECTION_COST
            }
            End::TargetClosesChannels => {
                world.ended.send_replace(true);
                // Their output still goes to the client, once it reads.
                world.stalled.send_replace(false);
                CONNECTION_COST
            }
            End::ClientDisconnects => {
                client
                    .handle
                    .disconnect(russh::Disconnect::ByApplication, "", "")
                    .await
                    .unwrap();
                0
            }
            End::ClientVanishes => {
                client.vanish();
                0
            }
            End::SessionIsClosed => {
                let state = node.services.state.lock().await;
                for session in state.user_sessions.values() {
                    session.lock().await.handle.close();
                }
                0
            }
        };
        wait_until(&format!("{end:?}: what it took came back"), || {
            memory.used() == (connection, 0)
        })
        .await;
        client.vanish();
        wait_until(&format!("{end:?}: the connection's own came back"), || {
            memory.used() == (0, 0)
        })
        .await;
    }
}

/// Before the target is connected, only so many forwarding requests wait, with
/// names no longer than any could be; the rest are refused, not acknowledged.
#[tokio::test]
async fn forwards_waiting_for_the_target_are_limited() {
    let node = Node::start().await;
    let handles =
        RemoteClient::create(UserSessionId(Uuid::new_v4()), node.services.clone()).unwrap();
    let ask = async |command: RCCommand| {
        let (reply, answer) = oneshot::channel();
        handles.command_tx.send((command, Some(reply))).unwrap();
        answer.await.unwrap()
    };
    let long = "x".repeat(513);
    assert!(ask(RCCommand::ForwardTCPIP(long.clone(), 1)).await.is_err());
    assert!(ask(RCCommand::StreamlocalForward(long)).await.is_err());
    for port in 0..64 {
        ask(RCCommand::ForwardTCPIP("a".into(), port))
            .await
            .unwrap();
        ask(RCCommand::StreamlocalForward(port.to_string()))
            .await
            .unwrap();
    }
    for command in [
        RCCommand::ForwardTCPIP("a".into(), 64),
        RCCommand::StreamlocalForward("64".into()),
    ] {
        assert!(matches!(
            ask(command).await,
            Err(SshClientError::TooManyForwards)
        ));
    }
    ask(RCCommand::CancelTCPIPForward("a".into(), 5))
        .await
        .unwrap();
    ask(RCCommand::StreamlocalForward("64".into()))
        .await
        .expect("a cancelled one makes room");
}

/// Types `keys` one at a time.
async fn press(channel: &ClientChannel, keys: &[u8]) {
    for key in keys.chunks(1) {
        channel.data(key).await.unwrap();
    }
}

/// Reads what the terminal shows until it shows `text`.
async fn shows(channel: &mut ClientChannel, text: &str) {
    let mut shown = Vec::new();
    let read = async {
        while !String::from_utf8_lossy(&shown).contains(text) {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => shown.extend_from_slice(&data),
                Some(_) => {}
                None => panic!("closed: {}", String::from_utf8_lossy(&shown)),
            }
        }
    };
    within(text, read).await;
}

const TRUST: &str = "Trust this key? (y/n)";

/// However much was typed while the target was being connected, the question
/// about its host key is answered by the next key, and the target's shell
/// gets all of the rest, in order.
#[tokio::test]
async fn a_host_key_question_is_answered_behind_much_typed_input() {
    let node = Node::start_with(SshHostKeyVerificationMode::Prompt).await;
    node.world.silent.send_replace(true);
    let client = node.connect(0).await;
    let mut channel = client.terminal().await;
    let typed: Vec<u8> = (0..300_u32).map(|i| b'a' + (i % 20) as u8).collect();
    press(&channel, &typed).await;
    client.handled().await;

    node.world.silent.send_replace(false);
    shows(&mut channel, TRUST).await;
    press(&channel, b"y").await;
    let shell = || node.world.typed().is_some_and(|t| t.len() >= typed.len());
    within("the shell gets the input", wait_until("", shell)).await;
    press(&channel, b"z").await;
    let all = || node.world.typed().is_some_and(|t| t.ends_with(b"z"));
    within("the shell gets the last key", wait_until("", all)).await;
    let expected = [&typed[..], b"z"].concat();
    assert_eq!(node.world.typed(), Some(expected), "all but the answer");
}

/// A key typed before the question was asked does not answer it, not even
/// when the terminal is resized meanwhile, which passes merged input on.
#[tokio::test]
async fn a_key_typed_ahead_answers_no_host_key_question() {
    let node = Node::start_with(SshHostKeyVerificationMode::Prompt).await;
    node.world.silent.send_replace(true);
    let client = node.connect(0).await;
    let mut channel = client.terminal().await;
    press(&channel, &[b'k'; crate::server::MAX_QUEUED_MESSAGES]).await;
    press(&channel, b"y").await;
    client.handled().await;
    node.world.silent.send_replace(false);
    shows(&mut channel, TRUST).await;
    channel.window_change(100, 40, 0, 0).await.unwrap();
    client.handled().await;

    press(&channel, b"n").await;
    within("the connection ends", async {
        while channel.wait().await.is_some() {}
    })
    .await;
    assert_eq!(node.world.typed(), None, "no shell was started");
}

/// Ctrl-C gives a connection attempt up, however much was typed before it.
#[tokio::test]
async fn ctrl_c_is_seen_behind_much_typed_input() {
    let node = Node::start().await;
    node.world.silent.send_replace(true);
    let client = node.connect(0).await;
    let mut channel = client.terminal().await;
    press(&channel, &[b'k'; 300]).await;
    press(&channel, b"\x03").await;
    within("the connection ends", async {
        while channel.wait().await.is_some() {}
    })
    .await;
}

/// The client is refused a forward whose name is too long, or that is one too
/// many while the target is not connected.
#[tokio::test]
async fn a_client_is_refused_forwards_past_the_limit() {
    let node = Node::start().await;
    node.world.silent.send_replace(true);
    let client = node.connect(0).await;
    let long = "x".repeat(513);
    assert!(client.handle.tcpip_forward(long.clone(), 1).await.is_err());
    assert!(client.handle.streamlocal_forward(long).await.is_err());
    for port in 1..=128 {
        client.handle.tcpip_forward("a", port).await.unwrap();
    }
    assert!(client.handle.tcpip_forward("a", 129).await.is_err());
    assert!(client.handle.streamlocal_forward("a").await.is_err());
    client.handle.cancel_tcpip_forward("a", 1).await.unwrap();
    client.handle.streamlocal_forward("a").await.unwrap();
}

/// Names longer than any can be are refused, not kept.
#[tokio::test]
async fn overlong_names_are_refused() {
    let node = Node::start().await;
    let client = node.connect(0).await;
    let open = async |host: usize, origin: usize| {
        let (host, origin) = ("h".repeat(host), "o".repeat(origin));
        within(
            "an answer",
            client.handle.channel_open_direct_tcpip(host, 80, origin, 1),
        )
        .await
        .is_ok()
    };
    assert!(open(255, 255).await);
    assert!(!open(256, 1).await);
    assert!(!open(1, 256).await);
    let open = async |path: usize| {
        let path = "p".repeat(path);
        within(
            "an answer",
            client.handle.channel_open_direct_streamlocal(path),
        )
        .await
        .is_ok()
    };
    assert!(open(4096).await);
    assert!(!open(4097).await);

    let mut channel = client.open().await.unwrap();
    for (term, answer) in [(257, "Failure"), (256, "Success")] {
        channel
            .request_pty(true, &"t".repeat(term), 80, 24, 0, 0, &[])
            .await
            .unwrap();
        let message = within("an answer", channel.wait()).await.unwrap();
        assert_eq!(format!("{message:?}"), answer, "{term} bytes");
    }
    // As long a command as Linux takes is no trouble, and counts twice while
    // it waits: its recording begins with it.
    let long = "x".repeat(128 * KIB);
    channel.exec(true, long).await.unwrap();
    let message = within("an answer", channel.wait()).await.unwrap();
    assert_eq!(format!("{message:?}"), "Success", "a long command");
}

/// Connections made with tickets count for the user the tickets stand for.
#[tokio::test]
async fn tickets_count_for_their_user() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let mut clients = Vec::new();
    for tickets in 1..=2 {
        clients.push(node.connect_with_ticket(0).await);
        assert_eq!(memory.used().0, tickets * CONNECTION_COST);
    }
    clients[0].open().await.unwrap();
    assert!(memory.used().0 > 2 * CONNECTION_COST);
    clients.iter().for_each(Client::vanish);
    wait_until("it came back", || memory.used() == (0, 0)).await;
}

/// A connection for which its user has no room is closed once signed in, and
/// told why; that is logged like a refused channel. It leaves a ticket its use.
#[tokio::test]
async fn a_connection_without_room_is_closed() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let mut others = memory.budgets().0.share();
    take_all(&mut others);
    let ticket = node.ticket(0, Some(1)).await;
    for client in [
        node.connect(0).await,
        node.connect_as(ticket.clone(), 0).await,
    ] {
        let said = || client.farewell.lock().unwrap().is_some();
        within("the connection is closed", wait_until("", said)).await;
        assert_eq!(
            client.farewell.lock().unwrap().as_deref(),
            Some("too many connections")
        );
    }
    assert_eq!(node.refusals(0), 1);
    drop(others);
    for client in [node.connect(0).await, node.connect_as(ticket, 0).await] {
        let echo = client.run("echo").await.unwrap();
        client.echo(echo, KIB).await;
    }
}
