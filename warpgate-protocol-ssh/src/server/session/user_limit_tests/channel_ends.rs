//! What is left of a channel once it has ended, here and at the target, and
//! which channels are refused.

use super::*;
use crate::client::{CHANNEL_OUTPUT_COST, RCCommandReply};
use crate::server::CHANNEL_INPUT_COST;

/// A channel the client closes is closed at the target too, although the
/// program there takes no notice of the end of its input: it would hold one of
/// the few sessions a target allows on a connection.
#[tokio::test]
async fn a_channel_the_client_closes_is_closed_at_the_target() {
    let node = Node::start().await;
    let client = node.connect(0).await;
    // Before the target is connected a closed channel is not opened there.
    let _shell = client.terminal().await;
    wait_until("the shell started", || node.world.typed().is_some()).await;
    for closed in 1..=3 {
        let channel = client.run("stay").await.unwrap();
        channel.eof().await.unwrap();
        channel.close().await.unwrap();
        node.world.closed(closed).await;
    }
    let forwarded = client
        .handle
        .channel_open_direct_tcpip("a", 1, "b", 2)
        .await
        .unwrap();
    forwarded.close().await.unwrap();
    node.world.closed(4).await;
}

/// The end of a client's input is not the end of its channel: what the program
/// says after it, and how it ends, still arrive.
#[tokio::test]
async fn output_after_the_end_of_the_input_arrives() {
    let node = Node::start().await;
    let client = node.connect(0).await;
    let mut channel = client.run("afterwards").await.unwrap();
    channel.data(&b"input"[..]).await.unwrap();
    channel.eof().await.unwrap();
    node.world.reported("end of input").await;
    client.handled().await;
    assert_eq!(*node.world.closed.borrow(), 0);

    node.world.ended.send_replace(true);
    let (mut output, mut status) = (Vec::new(), None);
    within("the channel ends", async {
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } => output.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                _ => {}
            }
        }
    })
    .await;
    assert_eq!((output.as_slice(), status), (&b"x"[..], Some(3)));
}

/// Nothing of a channel stays with the connection to the target once it has
/// ended, whichever side ends it, and what comes for it later does no harm.
#[tokio::test]
async fn an_ended_channel_leaves_no_entry() {
    let node = Node::start().await;
    let mut handles =
        RemoteClient::create(UserSessionId(Uuid::new_v4()), node.services.clone()).unwrap();
    let commands = handles.command_tx.clone();
    let send = |command, reply: Option<RCCommandReply>| commands.send((command, reply)).unwrap();
    let ask = async |command: RCCommand| {
        let (reply, answer) = oneshot::channel();
        send(command, Some(reply));
        within("an answer", answer).await.unwrap()
    };
    let on = |id, operation| send(RCCommand::Channel(id, operation), None);
    send(RCCommand::Connect(vec![node.target.clone()]), None);
    within("the target is connected", async {
        while !matches!(
            handles.event_rx.recv().await,
            Some(RCEvent::State(RCState::Connected))
        ) {}
    })
    .await;
    for end in ["client", "abort", "target", "forward"] {
        let id = Uuid::new_v4();
        let open = if end == "forward" {
            ChannelOperation::OpenDirectStreamlocal("stay".into())
        } else {
            ChannelOperation::OpenShell
        };
        ask(RCCommand::Channel(id, open)).await.unwrap();
        assert_eq!(handles.channels(), 1, "{end}");
        match end {
            "abort" => on(id, ChannelOperation::Abort),
            "target" => {
                on(id, ChannelOperation::RequestExec("echo".into()));
                on(id, ChannelOperation::Eof);
            }
            _ => on(id, ChannelOperation::Close),
        }
        within("the channel is reported closed", async {
            while !matches!(handles.event_rx.recv().await, Some(RCEvent::Close(ended)) if ended == id)
            {}
        })
        .await;
        within("its entry goes", async {
            while handles.channels() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        on(id, ChannelOperation::Data(Bytes::from_static(b"late")));
        on(id, ChannelOperation::Abort);
    }
    ask(RCCommand::ForwardTCPIP("a".into(), 2)).await.unwrap();
}

/// A channel that never opens at the target is reported closed too: one closed
/// before the target is connected, and one the target does not give.
#[tokio::test]
async fn a_channel_that_never_opens_is_reported_closed() {
    let node = Node::start().await;
    node.world.packet.store(1023, Ordering::SeqCst);
    let mut handles =
        RemoteClient::create(UserSessionId(Uuid::new_v4()), node.services.clone()).unwrap();
    let commands = handles.command_tx.clone();
    let send = |command| commands.send((command, None)).unwrap();
    let mut closed = async |id| {
        within("the channel is reported closed", async {
            while !matches!(handles.event_rx.recv().await, Some(RCEvent::Close(ended)) if ended == id)
            {}
        })
        .await;
    };
    let (early, refused) = (Uuid::new_v4(), Uuid::new_v4());
    send(RCCommand::Channel(early, ChannelOperation::OpenShell));
    send(RCCommand::Channel(early, ChannelOperation::Close));
    closed(early).await;
    send(RCCommand::Connect(vec![node.target.clone()]));
    send(RCCommand::Channel(refused, ChannelOperation::OpenShell));
    closed(refused).await;
}

/// A channel whose other end takes only tiny packets is refused, whoever opens
/// it: output cut up into them takes many times its size.
#[tokio::test]
async fn channels_with_tiny_packets_are_refused() {
    let node = Node::start().await;
    let name = format!("{}:box", node.users[0].0);
    for (packet, taken) in [(1023, false), (1024, true)] {
        // The client's end.
        node.world.reports.send_replace(vec![]);
        node.world.packet.store(PACKET, Ordering::SeqCst);
        let mut client = node.connect_with(name.clone(), 0, packet).await;
        assert_eq!(client.open().await.is_ok(), taken, "{packet}");
        let forward = client.handle.channel_open_direct_tcpip("a", 1, "b", 2);
        assert_eq!(within("an answer", forward).await.is_ok(), taken);
        let forward = client.handle.channel_open_direct_streamlocal("stay");
        assert_eq!(within("an answer", forward).await.is_ok(), taken);
        client.handle.tcpip_forward("call-back", 80).await.unwrap();
        let mut called = within("the client is asked", client.forwarded.recv())
            .await
            .unwrap();
        if taken {
            let greeting = within("the greeting", called.wait()).await;
            assert!(matches!(greeting, Some(ChannelMsg::Data { data }) if data[..] == *b"hello"));
        } else {
            within("it is closed", async {
                while let Some(message) = called.wait().await {
                    assert!(!matches!(message, ChannelMsg::Data { .. }));
                }
            })
            .await;
            node.world.reported("closed").await;
        }
        client.vanish();

        // The target's end.
        node.world.reports.send_replace(vec![]);
        node.world.closed.send_replace(0);
        node.world.packet.store(packet, Ordering::SeqCst);
        let mut client = node.connect(0).await;
        client.handle.tcpip_forward("call-back", 80).await.unwrap();
        if taken {
            within("the client is asked", client.forwarded.recv())
                .await
                .unwrap();
            client.open().await.unwrap();
        } else {
            node.world.reported("refused").await;
            let opened = client.open().await;
            assert!(
                matches!(
                    opened,
                    Err(russh::Error::ChannelOpenFailure(
                        ChannelOpenFailure::ConnectFailed
                    ))
                ),
                "{:?}",
                opened.err()
            );
            node.world.closed(1).await;
        }
        client.vanish();
    }
}

/// An open that finds no room at the target's side is refused like one that
/// finds none at the client's, and is no error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_without_room_at_the_target_is_a_shortage() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let client = node.connect(0).await;
    // The target ends a channel whose output the client does not read: only
    // the output still counts.
    node.world.stalled.send_replace(true);
    client.flow().await.unwrap();
    node.world.settle().await;
    node.world.ended.send_replace(true);
    wait_until("only its output is left", || {
        let (all, windows) = memory.used();
        all - windows == CONNECTION_COST + CHANNEL_OUTPUT_COST
    })
    .await;

    let mut others = memory.budgets().0.share();
    take_all(&mut others);
    others.shrink_to(others.amount() - CHANNEL_INPUT_COST);
    let opened = client.open().await;
    assert!(is_shortage(&opened), "{:?}", opened.err());
    let errors = log_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|values| {
            values
                .get("error")
                .is_some_and(|error| error.contains("TooManyChannels"))
        })
        .count();
    assert_eq!(errors, 0);
}
