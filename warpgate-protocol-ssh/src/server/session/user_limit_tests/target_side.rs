//! What a target can make a connection hold, and what becomes of its output
//! when it ends the connection.

use russh::server::Msg;

use super::*;
use crate::client::{MAX_SOCKET_PATH, OPENS_WAITING, RCCommandReply, TestedHandler};
use crate::connection_memory::ConnectionMemory;

/// Fills the window the test's client gives.
const FILLER: usize = 64 * KIB;
/// More small pieces of output than the queues towards the client hold, less
/// than a channel's first window.
const PIECES: usize = 1500;

/// Piece `i` of the "last-words" on one of its streams.
fn piece(i: usize) -> String {
    format!("{i:020}")
}

pub(super) fn run(
    command: &[u8],
    channel: russh::Channel<Msg>,
    handle: russh::server::Handle,
    world: World,
) {
    let id = channel.id();
    match command {
        // Writes a lot in small pieces, says how it ended and disconnects.
        b"last-words" => {
            tokio::spawn(async move {
                channel.data_bytes(vec![b'.'; FILLER]).await?;
                for i in 0..PIECES {
                    let bytes = Bytes::from(piece(i));
                    if i % 2 == 0 {
                        channel.data_bytes(bytes).await?;
                    } else {
                        channel.extended_data_bytes(1, bytes).await?;
                    }
                }
                let _ = handle.exit_status_request(id, 7).await;
                handle
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        String::new(),
                        String::new(),
                    )
                    .await?;
                // Gone once the connection has ended.
                while handle.eof(id).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                world.ended.send_replace(true);
                Ok::<_, russh::Error>(())
            });
        }
        // Says again and again how it ended.
        b"repeat" => {
            tokio::spawn(async move {
                for _ in 0..1000 {
                    let _ = handle.exit_status_request(id, 7).await;
                    let _ = handle.eof(id).await;
                }
            });
        }
        // Opens channels that name more or less, and says which it got.
        b"names" => {
            tokio::spawn(async move {
                let report = |what: &str, opened: Result<russh::Channel<Msg>, russh::Error>| {
                    let line = format!("{what} {}", opened.is_ok());
                    world.reports.send_modify(|reports| reports.push(line));
                };
                for len in [255, 256] {
                    let long = "x".repeat(len);
                    let opened = handle.channel_open_forwarded_tcpip(&long, 1, "a", 1).await;
                    report(&format!("connected-{len}"), opened);
                    let opened = handle.channel_open_forwarded_tcpip("a", 1, &long, 1).await;
                    report(&format!("originator-{len}"), opened);
                    let opened = handle.channel_open_x11(&long, 1).await;
                    report(&format!("x11-{len}"), opened);
                }
                for len in [MAX_SOCKET_PATH, MAX_SOCKET_PATH + 1] {
                    let path = "x".repeat(len);
                    let opened = handle.channel_open_forwarded_streamlocal(path).await;
                    report(&format!("path-{len}"), opened);
                }
                report("agent", handle.channel_open_agent().await);
                for _ in 0..OPENS_WAITING / MAX_SOCKET_PATH + 5 {
                    let path = "x".repeat(MAX_SOCKET_PATH);
                    let opened = handle.channel_open_forwarded_streamlocal(path).await;
                    report("more", opened);
                }
                report("done", Err(russh::Error::Disconnect));
            });
        }
        // Reads its input to the end and, once told to, says something more.
        b"afterwards" => {
            tokio::spawn(async move {
                let (mut read, write) = channel.split();
                while !matches!(read.wait().await, None | Some(ChannelMsg::Eof)) {}
                world.report("end of input".into());
                let _ = world.ended.subscribe().wait_for(|ended| *ended).await;
                write.data_bytes(&b"x"[..]).await?;
                write.exit_status(3).await?;
                write.close().await
            });
        }
        // Others go on for good, whatever their input does.
        _ => {}
    }
}

/// Starts "last-words" for a client that reads nothing yet, and waits until the
/// target is gone.
async fn last_words(node: &Node) -> (Client, ClientChannel) {
    let client = node.connect(0).await;
    let channel = client.run("last-words").await.unwrap();
    let mut ended = node.world.ended.subscribe();
    tokio::time::timeout(PATIENCE, ended.wait_for(|ended| *ended))
        .await
        .expect("the target wrote it all")
        .unwrap();
    (client, channel)
}

/// A target that writes and disconnects at once: a client that reads slowly,
/// over longer than either limit on waiting for it, still gets every byte, each
/// stream in order, and then how the program ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_client_gets_the_last_output_of_a_target_that_is_gone() {
    let node = Node::start().await;
    let (_client, mut channel) = last_words(&node).await;
    let start = Instant::now();
    let (mut output, mut errors, mut status) = (Vec::new(), Vec::new(), None);
    let mut pause_at = 0;
    tokio::time::timeout(PATIENCE, async {
        loop {
            if output.len() + errors.len() >= pause_at {
                pause_at += 12 * KIB;
                tokio::time::sleep(Duration::from_millis(900)).await;
            }
            // One small piece at a time, as the client's queue has it.
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => output.extend_from_slice(&data),
                Some(ChannelMsg::ExtendedData { data, .. }) => errors.extend_from_slice(&data),
                Some(ChannelMsg::ExitStatus { exit_status }) => status = Some(exit_status),
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .unwrap();
    let of = |rest: usize| (0..PIECES).filter(move |i| i % 2 == rest).map(piece);
    let expected = ".".repeat(FILLER) + &of(0).collect::<String>();
    assert_eq!(output.len(), expected.len());
    assert!(output == expected.as_bytes());
    assert_eq!(errors.len(), of(1).map(|piece| piece.len()).sum::<usize>());
    assert!(errors == of(1).collect::<String>().as_bytes());
    assert_eq!(status, Some(7));
    assert!(start.elapsed() > OUTPUT_STALL_LIMIT, "it was read slowly");
}

/// A client that takes nothing of the last output does not hold the session for
/// good, whatever else it sends, and all the session took comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_does_not_hold_the_session() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let (_client, channel) = last_words(&node).await;
    assert_ne!(memory.used().0, 0);
    tokio::time::timeout(OUTPUT_STALL_LIMIT + DISCONNECT_FLUSH_TIMEOUT * 2, async {
        while memory.used() != (0, 0) {
            let _ = channel.window_change(80, 24, 0, 0).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the session ended");
}

/// The client's own disconnect ends the wait for its reading at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disconnect_ends_the_wait_for_the_last_output() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let (client, _channel) = last_words(&node).await;
    assert_ne!(memory.used().0, 0);
    let start = Instant::now();
    client.vanish();
    wait_until("all came back", || memory.used() == (0, 0)).await;
    assert!(start.elapsed() < OUTPUT_STALL_LIMIT / 2);
}

/// With no one taking events, neither channels whose open is not yet reported
/// nor repeated events stop the connection to the target from being read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_target_is_read_while_events_wait() {
    let node = Node::start().await;
    let handles =
        RemoteClient::create(UserSessionId(Uuid::new_v4()), node.services.clone()).unwrap();
    let send = |command, reply: Option<RCCommandReply>| {
        handles.command_tx.send((command, reply)).unwrap();
    };
    let ask = async |command: RCCommand| {
        let (reply, answer) = oneshot::channel();
        send(command, Some(reply));
        tokio::time::timeout(Duration::from_secs(5), answer)
            .await
            .expect("the target's answer was read")
            .unwrap()
            .unwrap();
    };
    send(RCCommand::Connect(node.chain()), None);
    // Answered only once the target is connected.
    ask(RCCommand::ForwardTCPIP("a".into(), 1)).await;
    wait_until("connected", || handles.event_rx.len() >= 2).await;
    for _ in 0..EVENT_QUEUE_CAPACITY + 10 {
        let open = ChannelOperation::OpenShell;
        ask(RCCommand::Channel(Uuid::new_v4(), open)).await;
    }
    // On a channel whose open waits to be reported.
    let speaks_first = ChannelOperation::OpenDirectStreamlocal("repeat".into());
    ask(RCCommand::Channel(Uuid::new_v4(), speaks_first)).await;
    for port in 2..20 {
        ask(RCCommand::ForwardTCPIP("a".into(), port)).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// What the target may name in the channels it opens is limited, as is how much
/// of it waits for the client, and a jump host may open none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_channels_a_target_opens_are_limited() {
    let node = Node::start().await;
    for last in [true, false] {
        node.world.reports.send_replace(vec![]);
        let memory = Arc::new(ConnectionMemory::default());
        let (event_tx, _events) = tokio::sync::mpsc::unbounded_channel();
        let handler = TestedHandler {
            target_id: node.target_id,
            limited_creator: None,
            ssh_options: node.target.clone(),
            event_tx,
            services: node.services.clone(),
            session_id: UserSessionId(Uuid::new_v4()),
            last,
            memory: memory.clone(),
        };
        let address = (node.target.host.as_str(), node.target.port);
        let mut session = russh::client::connect(Arc::default(), address, handler)
            .await
            .unwrap();
        assert!(
            session
                .authenticate_password("root", "unused")
                .await
                .unwrap()
                .success()
        );
        let channel = session.channel_open_session().await.unwrap();
        channel.exec(false, "names").await.unwrap();
        let mut reports = node.world.reports.subscribe();
        let done = |reports: &Vec<String>| reports.last().is_some_and(|line| line == "done false");
        let reports = tokio::time::timeout(PATIENCE, reports.wait_for(done))
            .await
            .unwrap()
            .unwrap()
            .clone();
        let opened: Vec<_> = reports
            .iter()
            .filter_map(|line| line.strip_suffix(" true"))
            .collect();
        if !last {
            assert_eq!(opened, Vec::<&str>::new(), "from a jump host");
            continue;
        }
        let path = format!("path-{MAX_SOCKET_PATH}");
        assert_eq!(
            opened[..5],
            ["connected-255", "originator-255", "x11-255", &path, "agent"]
        );
        let more = opened.len() - 5;
        assert!(more > 0 && opened[5..].iter().all(|what| *what == "more"));
        assert!(more < OPENS_WAITING / MAX_SOCKET_PATH, "{more} more wait");
        assert!(memory.opens.used() <= OPENS_WAITING);
    }
}
