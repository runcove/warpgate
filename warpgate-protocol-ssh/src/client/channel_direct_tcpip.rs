use std::ops::ControlFlow;

use anyhow::Result;
use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::sync::Notify;
use tokio::sync::mpsc::{Sender, UnboundedReceiver};
use tokio_util::sync::CancellationToken;
use tracing::*;
use uuid::Uuid;
use warpgate_common::UserSessionId;
use warpgate_common::helpers::logging::variant_name;

use super::channel_pump::{FromTarget, TargetWriter, forward_output, pump, write_data};
use super::channel_session::close_target_side;
use super::error::SshClientError;
use super::output_window::OutputWindow;
use crate::{ChannelOperation, RCEvent};

pub struct DirectTCPIPChannel {
    /// The open to report first, and what the target sends. Taken by the pump,
    /// which drops it as it ends: nobody reads the channel after it.
    incoming: Option<(RCEvent, ChannelReadHalf)>,
    writer: DirectTCPIPWriter,
    channel_id: Uuid,
    ops_rx: UnboundedReceiver<ChannelOperation>,
    abort: CancellationToken,
    events_tx: Sender<RCEvent>,
    session_id: UserSessionId,
    window: OutputWindow,
}

struct DirectTCPIPWriter {
    write_half: ChannelWriteHalf<Msg>,
    channel_id: Uuid,
    session_id: UserSessionId,
}

impl TargetWriter for DirectTCPIPWriter {
    async fn apply(
        &self,
        operation: ChannelOperation,
        taken: &Notify,
    ) -> Result<ControlFlow<()>, SshClientError> {
        match operation {
            ChannelOperation::Data(data) => {
                write_data(&self.write_half, None, data, taken).await?;
            }
            ChannelOperation::Eof => {
                self.write_half.eof().await?;
            }
            ChannelOperation::Close | ChannelOperation::Abort => {
                return Ok(ControlFlow::Break(()));
            }
            ChannelOperation::RequestCharge(charge) => drop(charge),
            operation => {
                warn!(client_channel=%self.channel_id, operation=%variant_name(&operation), session=%self.session_id, "unexpected client_channel operation");
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}

impl DirectTCPIPChannel {
    pub fn new(
        opened: RCEvent,
        client_channel: Channel<Msg>,
        channel_id: Uuid,
        ops_rx: UnboundedReceiver<ChannelOperation>,
        abort: CancellationToken,
        events_tx: Sender<RCEvent>,
        session_id: UserSessionId,
        window: OutputWindow,
    ) -> Self {
        let (read_half, write_half) = client_channel.split();
        Self {
            incoming: Some((opened, read_half)),
            writer: DirectTCPIPWriter {
                write_half,
                channel_id,
                session_id,
            },
            channel_id,
            ops_rx,
            abort,
            events_tx,
            session_id,
            window,
        }
    }

    /// Exactly one `RCEvent::Close` is delivered for the channel however the pump ends —
    /// the target closing it, Warpgate closing it, or an error — so the client side of a
    /// forwarded connection is never left open.
    pub async fn run(mut self) -> Result<(), SshClientError> {
        let result = self.pump().await;
        // Queued input will never be written: drop it now so it gives its
        // share of the budget back before the target-side close.
        while self.ops_rx.try_recv().is_ok() {}
        let _ = tokio::join!(
            self.events_tx.send(RCEvent::Close(self.channel_id)),
            close_target_side(&self.writer.write_half, self.channel_id),
        );
        result
    }

    async fn pump(&mut self) -> Result<(), SshClientError> {
        let Some((opened, read_half)) = self.incoming.take() else {
            return Ok(());
        };
        pump(
            &self.writer,
            &mut self.ops_rx,
            &self.abort,
            forward_output(
                read_half,
                &self.window,
                &self.events_tx,
                self.channel_id,
                opened,
                |message| from_target(message, self.channel_id, self.session_id),
            ),
        )
        .await
    }
}

/// What a message from the target is to a forwarded connection.
fn from_target(message: ChannelMsg, channel_id: Uuid, session_id: UserSessionId) -> FromTarget {
    match message {
        ChannelMsg::Data { data } => FromTarget::Output(None, data),
        ChannelMsg::Close => FromTarget::End,
        ChannelMsg::Eof => FromTarget::Event(RCEvent::Eof(channel_id)),
        message => {
            warn!(client_channel=%channel_id, operation=%variant_name(&message), session=%session_id, "unexpected client_channel operation");
            match message {
                ChannelMsg::ExtendedData { data, .. } => FromTarget::Skipped(data.len()),
                _ => FromTarget::Nothing,
            }
        }
    }
}

impl Drop for DirectTCPIPChannel {
    fn drop(&mut self) {
        info!(client_channel=%self.channel_id, session=%self.session_id, "Closed");
    }
}
