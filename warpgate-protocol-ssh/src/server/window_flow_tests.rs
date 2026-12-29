//! A real russh client against the real [`ServerHandler`], over TCP, with a
//! stand-in for the session and the target behind it: client input reaches
//! the stand-in as `Data` events, and the test decides when the "target" takes
//! it (drops it). These check that a channel's input is held back by its SSH
//! window, per channel, while the connection's reader keeps going.

use std::net::Shutdown;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::Handle;
use russh::{ChannelId, ChannelMsg};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio_util::sync::CancellationToken;
use warpgate_common::helpers::rng::get_crypto_rng;

use super::russh_handler::{
    CHANNEL_WINDOW, CONNECTION_INPUT_LIMIT, CONNECTION_WINDOW_POOL, ChannelInputs, INITIAL_WINDOW,
    MAX_CHANNELS_PER_CONNECTION, MAX_QUEUED_MESSAGES, QUEUED_MESSAGE_COST, REQUEST_QUEUE_LIMIT,
    ServerHandler, ServerHandlerEvent,
};

const MIB: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

fn handler(event_tx: UnboundedSender<ServerHandlerEvent>, inputs: ChannelInputs) -> ServerHandler {
    ServerHandler::new(event_tx, None, inputs)
}

/// As Warpgate's own server config, as far as channel flow goes.
fn server_config() -> russh::server::Config {
    // `Config` is `#[non_exhaustive]` from russh 0.66, so set fields on the default.
    let mut config = russh::server::Config::default();
    config.keys = vec![PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()];
    config.auth_rejection_time = Duration::from_millis(1);
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    config.window_size = INITIAL_WINDOW;
    config.window_adjust_on_receipt = false;
    config
}

/// What the stand-in session saw, by event name.
#[derive(Default)]
struct Seen(Mutex<Vec<String>>);

impl Seen {
    fn push(&self, what: impl Into<String>) {
        self.0.lock().unwrap().push(what.into());
    }

    fn count(&self, what: &str) -> usize {
        self.0.lock().unwrap().iter().filter(|w| *w == what).count()
    }

    fn any(&self, what: &str) -> bool {
        self.count(what) > 0
    }
}

/// Client input as it reaches the target: (channel number, bytes). The bytes
/// give their window back once dropped.
type TargetInput = UnboundedReceiver<(u32, Bytes)>;

struct Harness {
    client: russh::client::Handle<Client>,
    /// The client's socket, to cut the connection from underneath.
    client_socket: std::net::TcpStream,
    target: TargetInput,
    seen: Arc<Seen>,
    /// The server's handle, once the client has authenticated.
    server: Arc<Mutex<Option<Handle>>>,
    /// Cancelled when the stand-in session sees the handler go away, as the
    /// real session cancels its approval wait.
    disconnected: CancellationToken,
    /// While set, the stand-in session refuses channel opens.
    refuse_opens: Arc<AtomicBool>,
    /// The connection's channel input state.
    inputs: ChannelInputs,
}

struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// A connection through the real handler, authenticated. When `live`, a
/// channel's requests reach the target at once; otherwise they keep waiting
/// for it (still connecting, or waiting for approval).
async fn connect(live: bool) -> Harness {
    connect_with(live, |handler| handler, russh::client::Config::default()).await
}

/// As [`connect`], with `wrap` around the real handler and the client's own
/// config.
async fn connect_with<H, W>(live: bool, wrap: W, client_config: russh::client::Config) -> Harness
where
    H: russh::server::Handler + Send + 'static,
    W: FnOnce(ServerHandler) -> H,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_stream = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server_stream, _) = listener.accept().await.unwrap();
    let client_socket =
        std::net::TcpStream::from(client_stream.as_fd().try_clone_to_owned().unwrap());

    let inputs = ChannelInputs::default();
    let (event_tx, mut events) = unbounded_channel();
    let (target_tx, target) = unbounded_channel();
    let seen = Arc::new(Seen::default());
    let server = Arc::new(Mutex::new(None));
    let disconnected = CancellationToken::new();
    let refuse_opens = Arc::new(AtomicBool::new(false));
    let handler = wrap(handler(event_tx, inputs.clone()));

    tokio::spawn({
        let seen = seen.clone();
        let server = server.clone();
        let disconnected = disconnected.clone();
        let refuse_opens = refuse_opens.clone();
        async move {
            #[allow(clippy::collection_is_never_read)]
            let mut waiting = Vec::new();
            while let Some(event) = events.recv().await {
                match event {
                    ServerHandlerEvent::AuthPassword(_, _, reply) => {
                        let _ = reply.send(russh::server::Auth::Accept);
                    }
                    ServerHandlerEvent::Authenticated(handle) => {
                        *server.lock().unwrap() = Some(handle.0);
                    }
                    ServerHandlerEvent::ChannelOpenSession(_, reply) => {
                        if refuse_opens.load(Ordering::SeqCst) {
                            reply
                                .0
                                .reject(russh::ChannelOpenFailure::ConnectFailed)
                                .await;
                            continue;
                        }
                        reply.0.accept().await;
                    }
                    ServerHandlerEvent::RequestCharge(_, charge) => {
                        if !live {
                            waiting.push(charge);
                        }
                    }
                    ServerHandlerEvent::ExecRequest(_, _, reply) => {
                        seen.push("exec");
                        let _ = reply.send(true);
                    }
                    ServerHandlerEvent::Data(channel, data, reply)
                    | ServerHandlerEvent::MergedData(channel, data, reply) => {
                        if data.is_empty() {
                            seen.push("empty data");
                        }
                        let _ = target_tx.send((u32::from(channel.0), data));
                        let _ = reply.send(());
                    }
                    ServerHandlerEvent::EnvRequest(_, _, _, reply) => {
                        seen.push("env");
                        let _ = reply.send(());
                    }
                    ServerHandlerEvent::Disconnect => {
                        seen.push("disconnect");
                        disconnected.cancel();
                    }
                    other => {
                        // The variant's name; its reply, if any, is dropped,
                        // which the handler takes as done.
                        let name = format!("{other:?}");
                        let name = name.split('(').next().unwrap_or_default().to_string();
                        seen.push(name);
                    }
                }
            }
        }
    });

    let config = Arc::new(server_config());
    tokio::spawn(async move {
        if let Ok(running) = russh::server::run_stream(config, server_stream, handler).await {
            let _ = running.await;
        }
    });

    let mut client = russh::client::connect_stream(Arc::new(client_config), client_stream, Client)
        .await
        .unwrap();
    assert!(
        client
            .authenticate_password("user", "pw")
            .await
            .unwrap()
            .success()
    );
    Harness {
        client,
        client_socket,
        target,
        seen,
        server,
        disconnected,
        refuse_opens,
        inputs,
    }
}

/// `len` bytes that differ from one position to the next, seeded per channel.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

async fn open_exec(client: &russh::client::Handle<Client>) -> russh::Channel<russh::client::Msg> {
    let channel = client.channel_open_session().await.unwrap();
    channel.exec(false, "upload").await.unwrap();
    channel
}

/// Sends `data` on `channel`, then EOF, in the background.
fn send_all(
    channel: russh::Channel<russh::client::Msg>,
    data: Vec<u8>,
) -> tokio::task::JoinHandle<Result<russh::Channel<russh::client::Msg>, russh::Error>> {
    tokio::spawn(async move {
        channel.data(&data[..]).await?;
        channel.eof().await?;
        Ok(channel)
    })
}

/// Takes the input that reaches the target for `channel` until `len` bytes
/// have, and returns those bytes. Each piece is dropped (which gives its
/// window back) as it goes, unless `keep`, when it is kept in `held`, as
/// input for other channels always is.
async fn take(
    target: &mut TargetInput,
    channel: u32,
    len: usize,
    keep: bool,
    held: &mut Vec<Bytes>,
) -> Vec<u8> {
    let mut got = Vec::with_capacity(len);
    while got.len() < len {
        // Per piece: a busy machine is slow, a stall brings nothing at all.
        let (number, data) = tokio::time::timeout(TIMEOUT, target.recv())
            .await
            .unwrap_or_else(|_| panic!("only {} of {len} bytes reached the target", got.len()))
            .expect("the target's input ended");
        if number == channel {
            got.extend_from_slice(&data);
            if keep {
                held.push(data);
            }
        } else {
            held.push(data);
        }
    }
    got
}

/// What has reached the target so far, without taking it.
fn queued(target: &mut TargetInput, held: &mut Vec<(u32, Bytes)>) {
    while let Ok(input) = target.try_recv() {
        held.push(input);
    }
}

/// (a) A 16 MiB upload to a target that reads nothing for several seconds,
/// longer than the old 1-15 s stall timeouts, then reads: every byte arrives,
/// in order, and while the target was not reading the client was held to the
/// channel's window.
#[tokio::test]
async fn an_upload_to_a_target_that_reads_late_gets_every_byte() {
    let mut h = connect(true).await;
    let channel = open_exec(&h.client).await;
    let number = u32::from(channel.id());
    let data = pattern(1, 16 * MIB);
    let sender = send_all(channel, data.clone());

    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut early = Vec::new();
    queued(&mut h.target, &mut early);
    let queued_bytes: usize = early.iter().map(|(_, d)| d.len()).sum();
    assert!(
        queued_bytes <= CHANNEL_WINDOW as usize,
        "{queued_bytes} bytes queued past the window"
    );
    assert!(
        !sender.is_finished(),
        "the client is held back by the window"
    );

    let mut got: Vec<u8> = early.into_iter().flat_map(|(_, d)| d.to_vec()).collect();
    let rest = data.len() - got.len();
    got.extend(take(&mut h.target, number, rest, false, &mut Vec::new()).await);
    assert!(got == data, "the bytes that arrived differ from those sent");
    tokio::time::timeout(TIMEOUT, sender)
        .await
        .expect("the upload did not finish")
        .unwrap()
        .expect("the upload failed");
    assert!(!h.seen.any("ChannelInputRefused") && !h.seen.any("ChannelStalled"));
}

/// (b) Heavy data both ways on one channel, with no pause, like
/// `zcat < big.gz`: the target writes four bytes of output for every byte of
/// input, and takes each piece of input only once its output is written. The
/// client reads as it sends, with a small window of its own (128 KiB), so the
/// server's output keeps waiting for the client's window adjustments, which
/// only a reader that never stops will see. Everything goes through.
#[tokio::test]
async fn a_large_two_way_transfer_completes() {
    const GROWTH: usize = 4;
    let mut client_config = russh::client::Config::default();
    client_config.window_size = 128 * 1024;
    let mut h = connect_with(true, |handler| handler, client_config).await;
    let channel = open_exec(&h.client).await;
    let id = channel.id();
    let server = h.server.lock().unwrap().clone().expect("authenticated");
    let total = 16 * MIB;
    let data = pattern(2, total);
    let expected: Vec<u8> = data.iter().flat_map(|b| [*b; GROWTH]).collect();

    // The target: writes each piece's output, then lets go of the piece.
    let mut target = std::mem::replace(&mut h.target, unbounded_channel().1);
    let target = tokio::spawn(async move {
        let mut taken = 0;
        while taken < total {
            let Some((_, piece)) = target.recv().await else {
                break;
            };
            taken += piece.len();
            let output: Vec<u8> = piece.iter().flat_map(|b| [*b; GROWTH]).collect();
            if server.data(id, Bytes::from(output)).await.is_err() {
                break;
            }
            drop(piece);
        }
        taken
    });

    let (mut read, write) = channel.split();
    let sender = tokio::spawn({
        let data = data.clone();
        async move { write.data(&data[..]).await }
    });
    let mut back = Vec::with_capacity(expected.len());
    while back.len() < expected.len() {
        // Per message, as in `take`.
        let message = tokio::time::timeout(TIMEOUT, read.wait())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "only {} of {} bytes of output arrived",
                    back.len(),
                    expected.len()
                )
            });
        match message {
            Some(ChannelMsg::Data { data }) => back.extend_from_slice(&data),
            Some(_) => {}
            None => break,
        }
    }
    assert!(
        back == expected,
        "the output differs from what the target wrote"
    );
    sender.await.unwrap().expect("sending failed");
    assert_eq!(target.await.unwrap(), total);
}

/// (c) Nine uploads to a target that never reads, each sent up to its window
/// and then closed by the client, and a healthy upload on the same connection
/// afterwards: the healthy one completes promptly.
#[tokio::test]
async fn a_healthy_channel_beside_aborted_uploads_completes() {
    let mut h = connect(true).await;
    let mut held = Vec::new();
    for seed in 0..9u8 {
        let channel = open_exec(&h.client).await;
        let number = u32::from(channel.id());
        // Up to the window: the client sends it all, the target takes none.
        let sender = send_all(channel, pattern(seed, INITIAL_WINDOW as usize));
        let _ = take(
            &mut h.target,
            number,
            INITIAL_WINDOW as usize,
            true,
            &mut held,
        )
        .await;
        let channel = tokio::time::timeout(TIMEOUT, sender)
            .await
            .expect("a window's worth of input must go out")
            .unwrap()
            .unwrap();
        channel.close().await.unwrap();
    }
    // The aborted channels' input is still queued for their target (`held`):
    // their close waits behind it, as the session's does.

    let channel = open_exec(&h.client).await;
    let number = u32::from(channel.id());
    let data = pattern(99, 8 * MIB);
    let sender = send_all(channel, data.clone());
    let started = std::time::Instant::now();
    let got = take(&mut h.target, number, data.len(), false, &mut held).await;
    assert!(got == data);
    tokio::time::timeout(Duration::from_secs(10), sender)
        .await
        .expect("the healthy upload did not finish promptly")
        .unwrap()
        .expect("the healthy upload failed");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
    drop(held);
}

/// Waits until every message the client sent before now has been handled by
/// the server: a channel open is answered only after them.
async fn settle(client: &russh::client::Handle<Client>) {
    tokio::time::timeout(TIMEOUT, client.channel_open_session())
        .await
        .expect("the server stopped answering")
        .unwrap();
}

/// (d) A flood of environment requests on a channel whose target has not
/// opened it: only a bounded number are queued, the rest are refused.
#[tokio::test]
async fn an_env_request_flood_is_bounded() {
    let h = connect(false).await;
    let channel = open_exec(&h.client).await;
    for i in 0..5_000 {
        channel.set_env(false, format!("V{i}"), "x").await.unwrap();
    }
    settle(&h.client).await;
    let queued = h.seen.count("env");
    assert!(
        queued * QUEUED_MESSAGE_COST <= REQUEST_QUEUE_LIMIT,
        "{queued} env requests queued for the target"
    );
}

/// While an approval is pending (the target never opens the channel), large
/// environment requests are charged by their size, so few of them wait, and
/// of a flood of exec requests only the first is taken.
#[tokio::test]
async fn exec_and_large_env_floods_during_an_approval_wait_are_bounded() {
    const VALUE: usize = 30 * 1024;
    let h = connect(false).await;
    let channel = h.client.channel_open_session().await.unwrap();
    let value = "v".repeat(VALUE);
    for i in 0..200 {
        channel
            .set_env(false, format!("V{i}"), value.clone())
            .await
            .unwrap();
    }
    for _ in 0..50 {
        channel.exec(false, "run").await.unwrap();
    }
    settle(&h.client).await;
    let env = h.seen.count("env");
    assert!(
        env * VALUE <= REQUEST_QUEUE_LIMIT,
        "{env} env requests of {VALUE} bytes queued for the target"
    );
    assert_eq!(h.seen.count("exec"), 1, "exec requests passed on");
}

/// (d) A flood of one-byte data messages on a channel whose target is not
/// reading: the window alone would let millions through, but past a bounded
/// number the messages are merged, so the queue stays bounded and the
/// channel, within its window, stays open.
#[tokio::test]
async fn a_flood_of_tiny_data_messages_is_merged() {
    let mut h = connect(true).await;
    let channel = open_exec(&h.client).await;
    for _ in 0..20_000 {
        channel.data_bytes(Bytes::from_static(b"x")).await.unwrap();
    }
    settle(&h.client).await;
    let mut held = Vec::new();
    queued(&mut h.target, &mut held);
    assert!(
        held.len() <= MAX_QUEUED_MESSAGES,
        "{} messages queued, past {MAX_QUEUED_MESSAGES}",
        held.len()
    );
    assert!(
        !h.seen.any("ChannelInputRefused"),
        "the channel was closed: {:?}",
        h.seen.0.lock().unwrap()
    );
}

/// 20,000 writes of 100 bytes, sent as far as the window lets them while the
/// target is still connecting: none is refused, and once the target reads,
/// every byte arrives in order.
#[tokio::test]
async fn many_small_writes_to_a_connecting_target_all_arrive() {
    let mut h = connect(false).await;
    let channel = open_exec(&h.client).await;
    let number = u32::from(channel.id());
    let data = pattern(7, 20_000 * 100);
    let sender = tokio::spawn({
        let data = data.clone();
        async move {
            for chunk in data.chunks(100) {
                channel.data(chunk).await.unwrap();
            }
        }
    });
    wait_until("the window is used up", || h.inputs.window(number).1 < 100).await;
    settle(&h.client).await;
    assert!(
        !h.seen.any("ChannelInputRefused"),
        "a client inside its window was refused"
    );
    let got = take(&mut h.target, number, data.len(), false, &mut Vec::new()).await;
    assert!(got == data, "the bytes that arrived differ from those sent");
    sender.await.unwrap();
}

/// A connection holds at most [`MAX_CHANNELS_PER_CONNECTION`] channels; the
/// one past it is refused. Closing a channel whose input the target has not
/// taken keeps its place, so opening, filling and closing channels over and
/// over stays under the cap; once the input is taken, the places come back.
/// A channel whose open the session refused gives its place back at once.
#[tokio::test]
async fn channels_past_the_cap_are_refused_and_fill_close_cycles_stay_under_it() {
    let mut h = connect(true).await;
    h.refuse_opens.store(true, Ordering::SeqCst);
    for _ in 0..2 * MAX_CHANNELS_PER_CONNECTION {
        assert!(h.client.channel_open_session().await.is_err());
    }
    h.refuse_opens.store(false, Ordering::SeqCst);

    let mut open = Vec::new();
    for _ in 0..MAX_CHANNELS_PER_CONNECTION {
        open.push(h.client.channel_open_session().await.unwrap());
    }
    assert!(
        h.client.channel_open_session().await.is_err(),
        "a channel past the cap was opened"
    );
    for channel in open.drain(..) {
        channel.close().await.unwrap();
    }
    settle_closed(&h.client).await;

    // Open, fill, close, repeat: the target takes none of it (`held`).
    let mut held = Vec::new();
    let mut opened = 0;
    for seed in 0..MAX_CHANNELS_PER_CONNECTION + 16 {
        let Ok(channel) = h.client.channel_open_session().await else {
            break;
        };
        opened += 1;
        let number = u32::from(channel.id());
        channel
            .data(&pattern(seed as u8, 64 * 1024)[..])
            .await
            .unwrap();
        take(&mut h.target, number, 64 * 1024, true, &mut held).await;
        channel.close().await.unwrap();
    }
    assert_eq!(opened, MAX_CHANNELS_PER_CONNECTION, "channels opened");

    drop(held);
    h.client
        .channel_open_session()
        .await
        .expect("the places came back once the input was taken");
}

/// Waits until the server has handled everything the client sent, when the
/// connection may have no place for a channel: the open that [`settle`]
/// sends is answered, whether or not it is refused.
async fn settle_closed(client: &russh::client::Handle<Client>) {
    let opened = tokio::time::timeout(TIMEOUT, client.channel_open_session())
        .await
        .expect("the server stopped answering");
    if let Ok(channel) = opened {
        channel.close().await.unwrap();
    }
}

/// (d) Empty data messages are dropped, not queued. A russh client never
/// sends one, so this server-side wrapper turns each `EMPTY` message from the
/// client into an empty one for the real handler.
#[tokio::test]
async fn empty_data_messages_are_not_queued() {
    let mut h = connect_with(true, EmptyWrapped, russh::client::Config::default()).await;
    let channel = open_exec(&h.client).await;
    for _ in 0..2_000 {
        channel
            .data_bytes(Bytes::from_static(EMPTY_MARKER))
            .await
            .unwrap();
    }
    settle(&h.client).await;
    let mut held = Vec::new();
    queued(&mut h.target, &mut held);
    assert!(!h.seen.any("empty data"), "empty data reached the target");
    assert!(held.is_empty(), "{} messages queued", held.len());
}

/// (e) The client disconnects while its session waits for approval (the
/// target never opens the channels) with two windows of input queued: the
/// handler goes away at once, which is what cancels the approval wait, and an
/// approval given afterwards starts nothing.
#[tokio::test]
async fn a_disconnect_during_an_approval_wait_is_seen_and_cancels_it() {
    let mut h = connect(false).await;
    let mut senders = Vec::new();
    for seed in 0..2u8 {
        let channel = open_exec(&h.client).await;
        senders.push(send_all(channel, pattern(seed, 3 * MIB)));
    }
    // Both channels' windows' worth is queued, and the clients are
    // held back for the rest. It stays queued (`_queued`): the approval has
    // not let anything through.
    let _queued = tokio::time::timeout(TIMEOUT, async {
        let mut held = Vec::new();
        loop {
            queued(&mut h.target, &mut held);
            let bytes: usize = held.iter().map(|(_, d)| d.len()).sum();
            if bytes >= 2 * INITIAL_WINDOW as usize {
                break held;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the channels' windows never filled");

    // The approver's decision, made after the client left: the real session
    // starts the target only if its wait was not cancelled first.
    let started = Arc::new(Mutex::new(false));
    let approver = tokio::spawn({
        let started = started.clone();
        let disconnected = h.disconnected.clone();
        async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !disconnected.is_cancelled() {
                *started.lock().unwrap() = true;
            }
        }
    });

    h.client_socket.shutdown(Shutdown::Both).unwrap();
    tokio::time::timeout(Duration::from_secs(2), h.disconnected.cancelled())
        .await
        .expect("the disconnect was not seen while the approval was pending");
    approver.await.unwrap();
    assert!(
        !*started.lock().unwrap(),
        "a command started for a client that left"
    );
    for sender in senders {
        sender.abort();
    }
}

const EMPTY_MARKER: &[u8] = b"EMPTY";

/// The real handler, with each `EMPTY` data message from the client handed to
/// it as an empty one.
struct EmptyWrapped(ServerHandler);

impl russh::server::Handler for EmptyWrapped {
    type Error = anyhow::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        self.0.auth_password(user, password).await
    }

    async fn auth_succeeded(
        &mut self,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.0.auth_succeeded(session).await
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.0.channel_open_session(channel, reply, session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.0.exec_request(channel, data, session).await
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let data = if data == EMPTY_MARKER { &[][..] } else { data };
        self.0.data(channel, data, session).await
    }
}

async fn wait_until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(TIMEOUT, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never happened: {what}"));
}

/// An upload to a target that keeps up gets the largest window, and gives it
/// back when the client closes the channel, or when it disconnects.
#[tokio::test]
async fn an_upload_gets_the_largest_window_and_gives_it_back() {
    let mut h = connect(true).await;
    let (pool, _) = h.inputs.budgets();
    let share = CHANNEL_WINDOW as usize - INITIAL_WINDOW as usize;
    for disconnect in [false, true] {
        let channel = open_exec(&h.client).await;
        let number = u32::from(channel.id());
        let sender = send_all(channel, pattern(3, 16 * MIB));
        take(&mut h.target, number, 16 * MIB, false, &mut Vec::new()).await;
        assert_eq!(h.inputs.window(number).0, CHANNEL_WINDOW as usize);
        assert_eq!(pool.used(), share);
        let channel = sender.await.unwrap().unwrap();
        if disconnect {
            h.client_socket.shutdown(Shutdown::Both).unwrap();
            h.inputs = ChannelInputs::default();
        } else {
            channel.close().await.unwrap();
        }
        wait_until("the share came back", || pool.used() == 0).await;
    }
}

/// With the connection's window pool used up, an upload still goes through, at
/// the window every channel starts with.
#[tokio::test]
async fn an_upload_completes_with_the_window_pool_used_up() {
    let mut h = connect(true).await;
    let (pool, _) = h.inputs.budgets();
    let _all = pool.take(CONNECTION_WINDOW_POOL).unwrap();
    let channel = open_exec(&h.client).await;
    let number = u32::from(channel.id());
    let data = pattern(4, 8 * MIB);
    let sender = send_all(channel, data.clone());
    let got = take(&mut h.target, number, data.len(), false, &mut Vec::new()).await;
    assert!(got == data, "the bytes that arrived differ from those sent");
    sender.await.unwrap().unwrap();
    assert_eq!(h.inputs.window(number).0, INITIAL_WINDOW as usize);
}

/// As many channels as a connection may have, all with windows as large as
/// they can get together, to targets that then read nothing: the client sends
/// all it is allowed, in small and large messages, with requests in between
/// until they are refused. What is held for it stays within
/// [`CONNECTION_INPUT_LIMIT`], and every channel stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn everything_a_connection_may_send_stays_within_its_limit() {
    const MESSAGE: usize = 32 * 1024;
    let mut h = connect(false).await;
    let (pool, requests) = h.inputs.budgets();
    let mut channels = Vec::new();
    for _ in 0..MAX_CHANNELS_PER_CONNECTION {
        channels.push(h.client.channel_open_session().await.unwrap());
    }

    // The targets read for a while, and every window grows.
    for _ in 0..24 {
        for channel in &channels {
            channel.data(&vec![0; MESSAGE][..]).await.unwrap();
            let number = u32::from(channel.id());
            take(&mut h.target, number, MESSAGE, false, &mut Vec::new()).await;
        }
    }
    // Then just enough more that all of each window is the client's to use.
    for channel in &channels {
        let number = u32::from(channel.id());
        loop {
            let (window, _, collected) = h.inputs.window(number);
            if collected == 0 {
                break;
            }
            let more = (window / 2).saturating_sub(collected).clamp(1, MESSAGE);
            channel.data(&vec![0; more][..]).await.unwrap();
            take(&mut h.target, number, more, false, &mut Vec::new()).await;
        }
    }
    let windows = |inputs: &ChannelInputs| -> (usize, usize) {
        channels
            .iter()
            .map(|channel| inputs.window(u32::from(channel.id())))
            .fold((0, 0), |sum, (window, remaining, _)| {
                (sum.0 + window, sum.1 + remaining)
            })
    };
    let (granted, usable) = windows(&h.inputs);
    assert_eq!(granted, usable, "all of it may be sent now");
    assert!(
        pool.used() > CONNECTION_WINDOW_POOL * 9 / 10,
        "only {} of the pool is used",
        pool.used()
    );

    // From here nothing is read. Everything goes out, by turns.
    let mut held = Vec::new();
    let mut peak = 0;
    for turn in 0.. {
        let mut sent = false;
        let asked = requests.used();
        for (index, channel) in channels.iter().enumerate() {
            let size = [400, 4_000, MESSAGE][index % 3];
            let mut left = h.inputs.window(u32::from(channel.id())).1.min(MESSAGE);
            while left > 0 {
                sent = true;
                let len = left.min(size);
                channel.data(&vec![0; len][..]).await.unwrap();
                left -= len;
            }
            channel
                .set_env(false, format!("V{turn}"), "v".repeat(index * 10))
                .await
                .unwrap();
        }
        // Answered once the server has handled all of it: there is no place
        // for another channel.
        assert!(h.client.channel_open_session().await.is_err());
        queued(&mut h.target, &mut held);
        peak = peak.max(h.inputs.held());
        if !sent && requests.used() == asked {
            break;
        }
    }
    let (_, usable) = windows(&h.inputs);
    let bytes: usize = held.iter().map(|(_, data)| data.len()).sum();
    println!(
        "peak {peak} bytes of {CONNECTION_INPUT_LIMIT}: windows {granted}, \
         {} messages of {bytes} bytes passed on, requests {}",
        held.len(),
        requests.used(),
    );
    assert_eq!(usable, 0, "the client sent all it may");
    assert!(peak > granted, "all of it is counted");
    assert!(peak <= CONNECTION_INPUT_LIMIT);
    assert!(
        requests.used() > 2 * MIB - 4096,
        "requests went on until they were refused"
    );
    assert!(!h.seen.any("ChannelInputRefused"), "a channel was closed");

    drop(held);
    for channel in &channels {
        channel.close().await.unwrap();
    }
    wait_until("the shares came back", || pool.used() == 0).await;
}
