use std::ops::ControlFlow;
use std::sync::Weak;
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use russh::client::{Handle, Handler, Msg};
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::sync::Notify;
use tokio::sync::mpsc::{Sender, UnboundedReceiver};
use tokio_util::sync::CancellationToken;
use tracing::*;
use uuid::Uuid;
use warpgate_common::UserSessionId;
use warpgate_common::helpers::logging::variant_name;

use super::channel_pump::{FromTarget, TargetWriter, forward_output, pump, write_data};
use super::error::SshClientError;
use super::handler::ClientHandler;
use super::output_window::{OutputWindow, exit_signal};
use crate::input_budget::RequestCharge;
use crate::{ChannelOperation, RCEvent};

/// The target-bound half of a session channel.
struct SessionWriter<H: Handler> {
    write_half: ChannelWriteHalf<Msg>,
    session: Weak<Handle<H>>,
}

pub struct SessionChannel {
    /// The open to report first, and what the target sends. Taken by the pump,
    /// which drops it as it ends: nobody reads the channel after it.
    incoming: Option<(RCEvent, ChannelReadHalf)>,
    writer: SessionWriter<ClientHandler>,
    channel_id: Uuid,
    ops_rx: UnboundedReceiver<ChannelOperation>,
    abort: CancellationToken,
    events_tx: Sender<RCEvent>,
    session_id: UserSessionId,
    window: OutputWindow,
    closed: bool,
}

impl SessionChannel {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        opened: RCEvent,
        client_channel: Channel<Msg>,
        channel_id: Uuid,
        ops_rx: UnboundedReceiver<ChannelOperation>,
        abort: CancellationToken,
        events_tx: Sender<RCEvent>,
        session_id: UserSessionId,
        window: OutputWindow,
        session: Weak<Handle<ClientHandler>>,
    ) -> Self {
        let (read_half, write_half) = client_channel.split();
        Self {
            incoming: Some((opened, read_half)),
            writer: SessionWriter {
                write_half,
                session,
            },
            channel_id,
            ops_rx,
            abort,
            events_tx,
            session_id,
            window,
            closed: false,
        }
    }

    /// The client's operations and the target's events run as two directions
    /// of one [`pump`], so a write that waits for the target's window never
    /// stops its output being read.
    ///
    /// However the pump ends, the target is told that the channel is closed:
    /// otherwise its program goes on, and the channel counts against the
    /// sessions it allows on one connection, until the connection ends.
    pub async fn run(mut self) -> Result<(), SshClientError> {
        let Some((opened, read_half)) = self.incoming.take() else {
            return Ok(());
        };
        let result = pump(
            &self.writer,
            &mut self.ops_rx,
            &self.abort,
            forward_output(
                read_half,
                &self.window,
                &self.events_tx,
                self.channel_id,
                opened,
                |message| from_target(message, self.channel_id),
            ),
        )
        .await;
        // Input still queued will never be written: drop it now so it gives
        // its share of the budget back instead of holding it for the time the
        // target-side close may take.
        while self.ops_rx.try_recv().is_ok() {}
        // The close is delivered, not attempted: a session that has just sent
        // much output leaves the queue full at the moment its channel ends, and
        // the client must still be told. Neither end waits for the other.
        let _ = tokio::join!(
            self.events_tx.send(RCEvent::Close(self.channel_id)),
            close_target_side(&self.writer.write_half, self.channel_id),
        );
        self.closed = true;
        result
    }

    /// Tells the client, for `Drop`, where there is nothing to await with.
    fn close(&mut self) {
        if !self.closed {
            let _ = self.events_tx.try_send(RCEvent::Close(self.channel_id));
            self.closed = true;
        }
    }
}

/// A [`RequestCharge`] in the place of data, of which there is none.
struct NoData(#[allow(dead_code)] RequestCharge);

impl AsRef<[u8]> for NoData {
    fn as_ref(&self) -> &[u8] {
        &[]
    }
}

impl<H: Handler> SessionWriter<H> {
    /// Gives `charge` back once russh has taken the requests before it out of
    /// its queue to write them. It goes through that queue itself, as data of
    /// no length, for which russh sends nothing.
    async fn return_behind_requests(&self, charge: RequestCharge) {
        if let Some(session) = self.session.upgrade() {
            let data = Bytes::from_owner(NoData(charge));
            let _ = session.data(self.write_half.id(), data).await;
        }
    }
}

impl<H: Handler> TargetWriter for SessionWriter<H> {
    async fn apply(
        &self,
        operation: ChannelOperation,
        taken: &Notify,
    ) -> Result<ControlFlow<()>, SshClientError> {
        let target = &self.write_half;
        match operation {
            ChannelOperation::Data(data) => {
                write_data(target, None, data, taken).await?;
            }
            ChannelOperation::ExtendedData { ext, data } => {
                write_data(target, Some(ext), data, taken).await?;
            }
            ChannelOperation::RequestPty(request) => {
                target
                    .request_pty(
                        false,
                        &request.term,
                        request.col_width,
                        request.row_height,
                        request.pix_width,
                        request.pix_height,
                        &request.modes,
                    )
                    .await?;
            }
            ChannelOperation::ResizePty(request) => {
                target
                    .window_change(
                        request.col_width,
                        request.row_height,
                        request.pix_width,
                        request.pix_height,
                    )
                    .await?;
            }
            ChannelOperation::RequestShell => {
                target.request_shell(true).await?;
            }
            ChannelOperation::RequestEnv(name, value) => {
                target.set_env(false, name, value).await?;
            }
            ChannelOperation::RequestExec(command) => {
                target.exec(true, command).await?;
            }
            ChannelOperation::RequestSubsystem(name) => {
                target.request_subsystem(true, &name).await?;
            }
            ChannelOperation::Eof => {
                target.eof().await?;
            }
            ChannelOperation::Signal(signal) => {
                target.signal(signal).await?;
            }
            ChannelOperation::RequestCharge(charge) => {
                self.return_behind_requests(charge).await;
            }
            ChannelOperation::OpenShell
            | ChannelOperation::OpenDirectTCPIP { .. }
            | ChannelOperation::OpenDirectStreamlocal { .. }
            | ChannelOperation::OpenX11 { .. } => unreachable!(),
            ChannelOperation::RequestX11(request) => {
                target
                    .request_x11(
                        false,
                        request.single_conection,
                        request.x11_auth_protocol,
                        request.x11_auth_cookie,
                        request.x11_screen_number,
                    )
                    .await?;
            }
            ChannelOperation::AgentForward => {
                target.agent_forward(false).await?;
            }
            ChannelOperation::Close | ChannelOperation::Abort => {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}

/// What a message from the target is to a session channel.
fn from_target(message: ChannelMsg, channel_id: Uuid) -> FromTarget {
    match message {
        ChannelMsg::Data { data } => {
            debug!(length = data.len(), "channel data");
            FromTarget::Output(None, data)
        }
        ChannelMsg::ExtendedData { data, ext } => FromTarget::Output(Some(ext), data),
        ChannelMsg::Close => FromTarget::End,
        // The client gets its replies from the russh handler, and only
        // shell/exec/subsystem ask the target for one, so this is the
        // target refusing to start the session.
        ChannelMsg::Failure => {
            warn!(channel=%channel_id, "Target refused to start the session");
            FromTarget::End
        }
        ChannelMsg::Eof => FromTarget::Event(RCEvent::Eof(channel_id)),
        ChannelMsg::ExitStatus { exit_status } => {
            FromTarget::Event(RCEvent::ExitStatus(channel_id, exit_status))
        }
        ChannelMsg::ExitSignal {
            core_dumped,
            error_message,
            lang_tag,
            signal_name,
        } => FromTarget::Event(exit_signal(
            channel_id,
            signal_name,
            core_dumped,
            &error_message,
            &lang_tag,
        )),
        ChannelMsg::Success | ChannelMsg::WindowAdjusted { .. } | ChannelMsg::XonXoff { .. } => {
            FromTarget::Nothing
        }
        message => {
            warn!("unhandled channel message: {}", variant_name(&message));
            FromTarget::Nothing
        }
    }
}

impl Drop for SessionChannel {
    fn drop(&mut self) {
        let () = self.close();
        info!(channel=%self.channel_id, session=%self.session_id, "Closed");
    }
}

/// Closes the target's end of a channel that is over here; nothing happens if
/// the target closed it. Bounded, as the target may not be answering.
pub(super) async fn close_target_side(write_half: &ChannelWriteHalf<Msg>, channel_id: Uuid) {
    match tokio::time::timeout(Duration::from_secs(5), write_half.close()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            debug!(channel=%channel_id, %error, "Could not close the channel at the target")
        }
        Err(_) => {
            debug!(channel=%channel_id, "Closing the channel at the target timed out")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use russh::keys::{Algorithm, PrivateKey};
    use russh::server::{Auth, ChannelOpenHandle, Session};
    use warpgate_common::helpers::rng::get_crypto_rng;

    use super::*;
    use crate::client::channel_direct_tcpip::DirectTCPIPChannel;
    use crate::client::channel_pump::INPUT_PART;
    use crate::connection_memory::ConnectionMemory;
    use crate::input_budget::{Budget, RequestBudgets};

    /// Accepts everything, and stops reading at the first request.
    struct Stalls;

    impl russh::server::Handler for Stalls {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: Channel<russh::server::Msg>,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn env_request(
            &mut self,
            _: russh::ChannelId,
            _: &str,
            _: &str,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            std::future::pending().await
        }
    }

    /// What the target takes on a channel before it has read any.
    const WINDOW: u32 = 64 * 1024;

    /// Accepts every channel, and says which ones were closed, and after how
    /// much input. It never closes one itself, as a program that takes no notice
    /// of its input's end.
    struct Outlasts {
        closed: tokio::sync::mpsc::UnboundedSender<(russh::ChannelId, usize)>,
        /// How long it takes to read a packet; without it none is read.
        pause: Option<Duration>,
        received: usize,
        unread: Vec<Channel<russh::server::Msg>>,
    }

    impl Outlasts {
        fn take(&mut self, mut channel: Channel<russh::server::Msg>) {
            let Some(pause) = self.pause else {
                self.unread.push(channel);
                return;
            };
            tokio::spawn(async move {
                while channel.wait().await.is_some() {
                    tokio::time::sleep(pause).await;
                }
            });
        }
    }

    impl russh::server::Handler for Outlasts {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<russh::server::Msg>,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            self.take(channel);
            reply.accept().await;
            Ok(())
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<russh::server::Msg>,
            _: &str,
            _: u32,
            _: &str,
            _: u32,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            self.take(channel);
            reply.accept().await;
            Ok(())
        }

        async fn channel_close(
            &mut self,
            channel: russh::ChannelId,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            let _ = self.closed.send((channel, self.received));
            Ok(())
        }

        async fn data(
            &mut self,
            _: russh::ChannelId,
            data: &[u8],
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            self.received += data.len();
            Ok(())
        }
    }

    /// A client that closes a channel, or gives it up, closes it at the target
    /// too, and is told so once. Input the target does not take does not keep
    /// the close from it, and input it takes slowly reaches it whole.
    #[tokio::test(start_paused = true)]
    async fn the_target_is_told_that_a_channel_is_closed() {
        const INPUT: usize = 8 * WINDOW as usize;
        const SLOW: Option<Duration> = Some(Duration::from_secs(20));
        let memory = Arc::new(ConnectionMemory::default());
        for (forwarded, last, input, pause, arrives) in [
            (false, ChannelOperation::Close, 0, None, 0),
            (false, ChannelOperation::Abort, 0, None, 0),
            (true, ChannelOperation::Close, 0, None, 0),
            (false, ChannelOperation::Close, INPUT, None, WINDOW as usize),
            (true, ChannelOperation::Close, INPUT, None, WINDOW as usize),
            (false, ChannelOperation::Close, INPUT, SLOW, INPUT),
            (true, ChannelOperation::Close, INPUT, SLOW, INPUT),
        ] {
            let (near, far) = tokio::io::duplex(64 * 1024);
            let (closed_tx, mut closed) = tokio::sync::mpsc::unbounded_channel();
            let mut config = russh::server::Config::default();
            config.window_size = WINDOW;
            config.keys =
                vec![PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()];
            let target = Outlasts {
                closed: closed_tx,
                pause,
                received: 0,
                unread: vec![],
            };
            tokio::spawn(async move {
                let session = russh::server::run_stream(Arc::new(config), far, target);
                session.await?.await
            });
            let mut session = russh::client::connect_stream(Arc::default(), near, Client)
                .await
                .unwrap();
            assert!(session.authenticate_none("a").await.unwrap().success());
            let channel = if forwarded {
                session.channel_open_direct_tcpip("h", 1, "h", 2).await
            } else {
                session.channel_open_session().await
            }
            .unwrap();
            let (target_id, id) = (channel.id(), Uuid::new_v4());
            let (ops, ops_rx) = tokio::sync::mpsc::unbounded_channel();
            let (events_tx, mut events) = tokio::sync::mpsc::channel(16);
            let window = OutputWindow::new(memory.output_place().unwrap(), Box::new(|_| {}));
            let (opened, abort) = (RCEvent::Opened(id), CancellationToken::new());
            let input = Bytes::from(vec![0; input]);
            ops.send(ChannelOperation::Data(input)).unwrap();
            ops.send(ChannelOperation::Eof).unwrap();
            ops.send(last).unwrap();
            let owner = UserSessionId(Uuid::new_v4());
            let run = async {
                if forwarded {
                    DirectTCPIPChannel::new(
                        opened, channel, id, ops_rx, abort, events_tx, owner, window,
                    )
                    .run()
                    .await
                } else {
                    let none = Weak::new();
                    SessionChannel::new(
                        opened, channel, id, ops_rx, abort, events_tx, owner, window, none,
                    )
                    .run()
                    .await
                }
            };
            run.await.unwrap();
            let told = tokio::time::timeout(Duration::from_secs(10), closed.recv()).await;
            let told = told.expect("the target is not told");
            assert_eq!(told, Some((target_id, arrives)));
            let mut closes = 0;
            while let Some(event) = events.recv().await {
                closes += usize::from(matches!(event, RCEvent::Close(_)));
            }
            assert_eq!(closes, 1, "the client is told once");
        }
    }

    struct Client;

    impl Handler for Client {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// Accepts every channel, and passes on each packet of input as it came.
    struct Packets(tokio::sync::mpsc::UnboundedSender<Vec<u8>>);

    impl russh::server::Handler for Packets {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: Channel<russh::server::Msg>,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn data(
            &mut self,
            _: russh::ChannelId,
            data: &[u8],
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            let _ = self.0.send(data.to_vec());
            Ok(())
        }
    }

    /// A target that takes larger packets than the parts input is written in,
    /// and has the window for all of it, gets the parts, whole and in order.
    #[tokio::test]
    async fn input_is_written_in_parts_whatever_the_target_takes() {
        const INPUT: usize = 8 * INPUT_PART + 1;
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (packets_tx, mut packets) = tokio::sync::mpsc::unbounded_channel();
        let mut config = russh::server::Config::default();
        config.window_size = 16 * 1024 * 1024;
        config.maximum_packet_size = 65535;
        config.keys = vec![PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()];
        tokio::spawn(async move {
            let target = Packets(packets_tx);
            let session = russh::server::run_stream(Arc::new(config), far, target).await?;
            session.await
        });
        let mut session = russh::client::connect_stream(Arc::default(), near, Client)
            .await
            .unwrap();
        assert!(session.authenticate_none("a").await.unwrap().success());
        let (_read, write_half) = session.channel_open_session().await.unwrap().split();
        assert!(write_half.writable_packet_size().await > INPUT_PART);
        let session = Arc::new(session);
        let writer = SessionWriter {
            write_half,
            session: Arc::downgrade(&session),
        };

        let input: Vec<u8> = (0..INPUT).map(|i| (i % 251) as u8).collect();
        let operation = ChannelOperation::Data(input.clone().into());
        let _ = writer.apply(operation, &Notify::new()).await.unwrap();
        let (mut arrived, mut largest) = (Vec::new(), 0);
        while arrived.len() < INPUT {
            let packet = tokio::time::timeout(Duration::from_secs(10), packets.recv())
                .await
                .expect("all of the input arrives")
                .unwrap();
            largest = largest.max(packet.len());
            arrived.extend(packet);
        }
        assert!(arrived == input, "what arrived differs from what was sent");
        assert_eq!(largest, INPUT_PART);
        drop((writer, session));
    }

    /// Requests count until russh writes them, not only until it has queued
    /// them: with a target that stops reading, all count but the one the
    /// target has and the one being written.
    #[tokio::test]
    async fn requests_count_until_they_are_written() {
        const REQUESTS: usize = 5;
        let (near, far) = tokio::io::duplex(1024);
        let mut config = russh::server::Config::default();
        config.keys = vec![PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()];
        tokio::spawn(async move {
            let session = russh::server::run_stream(Arc::new(config), far, Stalls).await?;
            session.await
        });
        let mut session = russh::client::connect_stream(Arc::default(), near, Client)
            .await
            .unwrap();
        assert!(session.authenticate_none("a").await.unwrap().success());
        let (_read, write_half) = session.channel_open_session().await.unwrap().split();
        let session = Arc::new(session);
        let writer = SessionWriter {
            write_half,
            session: Arc::downgrade(&session),
        };

        let limit = Budget::new(REQUESTS);
        let budgets = RequestBudgets::new(REQUESTS, limit.clone(), None, 0);
        for _ in 0..REQUESTS {
            let request = ChannelOperation::RequestEnv("V".into(), "v".repeat(100_000));
            let _ = writer.apply(request, &Notify::new()).await.unwrap();
            let charge = ChannelOperation::RequestCharge(budgets.charge(1).unwrap());
            let _ = writer.apply(charge, &Notify::new()).await.unwrap();
        }
        // Lets russh go on for as long as it can.
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
        assert!(
            (REQUESTS - 2..REQUESTS).contains(&limit.used()),
            "{} are counted",
            limit.used()
        );
        drop((writer, session));
    }
}
