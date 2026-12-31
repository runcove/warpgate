use std::sync::Arc;

use russh::client::{ChannelOpenHandle, Msg, Session};
use russh::keys::{PublicKey, PublicKeyBase64, PublicKeyOrCertificate};
use russh::{Channel, ChannelOpenFailure};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::*;
use warpgate_common::{TargetId, TargetSSHOptions, UserId, UserSessionId};
use warpgate_core::Services;
use warpgate_core::limited_accounts::{needs_known_host_key, stores_accepted_host_key};
use warpgate_db_entities::Parameters;
use warpgate_db_entities::Parameters::SshHostKeyVerificationMode;

use crate::connection_memory::{ChannelPlace, ConnectionMemory, SMALLEST_PACKET};
use crate::input_budget::Share;
use crate::known_hosts::{KnownHostValidationResult, KnownHosts};
use crate::server::QUEUED_MESSAGE_COST;
use crate::{ConnectionError, ForwardedStreamlocalParams, ForwardedTcpIpParams};

/// The longest address and socket path a channel the target opens may name.
const MAX_ADDRESS: usize = 255;
pub const MAX_SOCKET_PATH: usize = 4096;

/// What the names of the opens still waiting for the client may take on one
/// connection, each at least [`QUEUED_MESSAGE_COST`]: 128 opens with names of a
/// usual length. Opens past it are refused.
pub const OPENS_WAITING: usize = 64 * 1024;

/// Room for the names of one channel the target opened. Held until the client
/// has answered the open.
pub struct WaitingOpen {
    _names: Share,
}

impl std::fmt::Debug for WaitingOpen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WaitingOpen")
    }
}

#[derive(Debug)]
pub enum ClientHandlerEvent {
    HostKeyReceived(PublicKey),
    /// Whether the key is stored if it is accepted, and where to answer.
    HostKeyUnknown(PublicKey, bool, oneshot::Sender<bool>),
    ForwardedTcpIp(
        Channel<Msg>,
        ChannelPlace,
        ForwardedTcpIpParams,
        WaitingOpen,
    ),
    ForwardedStreamlocal(
        Channel<Msg>,
        ChannelPlace,
        ForwardedStreamlocalParams,
        WaitingOpen,
    ),
    ForwardedAgent(Channel<Msg>, ChannelPlace, WaitingOpen),
    X11(Channel<Msg>, ChannelPlace, String, u32, WaitingOpen),
    Disconnect,
}

pub struct ClientHandler {
    /// The target whose host this is: of the session, or a jump host.
    pub target_id: TargetId,
    /// The limited account that created that target, if one did.
    pub limited_creator: Option<UserId>,
    pub ssh_options: TargetSSHOptions,
    pub event_tx: UnboundedSender<ClientHandlerEvent>,
    pub services: Services,
    pub session_id: UserSessionId,
    /// The host is the target itself, whose channels are the client's. Nobody
    /// takes the channels a jump host opens: they are refused.
    pub last: bool,
    /// Has the room for the channels the target opens.
    pub memory: Arc<ConnectionMemory>,
}

impl ClientHandler {
    /// Whether the host's key is stored if somebody accepts it now, for the
    /// question. [`KnownHosts::trust_accepted`] decides once it is answered.
    async fn stores_accepted_key(&self) -> bool {
        stores_accepted_host_key(
            &self.services.db,
            self.limited_creator,
            self.target_id,
            &self.ssh_options.host,
            self.ssh_options.port,
        )
        .await
        .unwrap_or_else(|error| {
            error!(?error, session=%self.session_id, "Failed to tell whether the host key is stored");
            false
        })
    }

    /// Accepts a channel the target opens, which names `names`, each at most
    /// `longest` bytes. Refuses it, returning `None`, when a name is longer,
    /// when the target takes only packets below [`SMALLEST_PACKET`] on it, when
    /// too many opens wait for the client, or when there is no room for the
    /// channel's output.
    async fn accept(
        &self,
        channel: &Channel<Msg>,
        reply: ChannelOpenHandle,
        names: &[&str],
        longest: usize,
    ) -> Option<(ChannelPlace, WaitingOpen)> {
        if !self.last
            || names.iter().any(|name| name.len() > longest)
            || channel.max_packet_size() < SMALLEST_PACKET
        {
            debug!(session=%self.session_id, "Refusing a channel: from a jump host, or its address is too long, or its packets too small");
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return None;
        }
        let cost = names.iter().map(|name| name.len()).sum::<usize>();
        let waiting = self.memory.opens.take(cost.max(QUEUED_MESSAGE_COST));
        let Some((names, place)) = waiting.zip(self.memory.output_place()) else {
            debug!(session=%self.session_id, "Refusing a channel: no room for it");
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return None;
        };
        reply.accept().await;
        Some((place, WaitingOpen { _names: names }))
    }
}

impl russh::client::Handler for ClientHandler {
    type Error = ConnectionError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let server_public_key = server_public_key.public_key();
        let known_hosts = KnownHosts::new(&self.services.db);
        self.event_tx
            .send(ClientHandlerEvent::HostKeyReceived(
                server_public_key.clone(),
            ))
            .map_err(|_| ConnectionError::Internal)?;

        let mode = Parameters::Entity::get(&self.services.db)
            .await
            .map_err(|error| {
                error!(?error, session=%self.session_id, "Failed to read the host key verification mode");
                ConnectionError::Internal
            })?
            .ssh_host_key_verification;

        if mode == SshHostKeyVerificationMode::Ignore {
            debug!(session=%self.session_id, "Not checking the host key (verification is disabled)");
            return Ok(true);
        }

        match known_hosts
            .validate(
                &self.ssh_options.host,
                self.ssh_options.port,
                &server_public_key,
            )
            .await
        {
            Ok(KnownHostValidationResult::Valid) => Ok(true),
            Ok(KnownHostValidationResult::Invalid {
                key_type,
                key_base64,
            }) => {
                warn!(session=%self.session_id, "Host key is invalid!");
                Err(ConnectionError::HostKeyMismatch {
                    received_key_type: server_public_key.algorithm(),
                    received_key_base64: server_public_key.public_key_base64(),
                    known_key_type: key_type,
                    known_key_base64: key_base64,
                })
            }
            Ok(KnownHostValidationResult::Unknown) => {
                let (host, port) = (&self.ssh_options.host, self.ssh_options.port);
                if needs_known_host_key(self.limited_creator, &self.ssh_options.auth) {
                    warn!(session=%self.session_id, host, port, "Refusing the connection: the host key is unknown, and a limited user's target has a stored credential");
                    return Err(ConnectionError::HostKeyNotAdded);
                }
                warn!(session=%self.session_id, "Host key is unknown");

                let (tx, rx) = oneshot::channel();
                let stored = self.stores_accepted_key().await;
                self.event_tx
                    .send(ClientHandlerEvent::HostKeyUnknown(
                        server_public_key.clone(),
                        stored,
                        tx,
                    ))
                    .map_err(|_| ConnectionError::Internal)?;
                let accepted = rx.await.map_err(|_| ConnectionError::Internal)?;
                if accepted {
                    let stored = known_hosts
                        .trust_accepted(
                            self.limited_creator,
                            self.target_id,
                            host,
                            port,
                            &server_public_key,
                        )
                        .await;
                    match stored {
                        Ok(true) => {}
                        Ok(false) => {
                            warn!(session=%self.session_id, host, port, "Host key accepted for this connection only: other targets rely on it, or the limited user's target is no longer there");
                        }
                        Err(error) => {
                            error!(?error, session=%self.session_id, "Failed to save host key");
                        }
                    }
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            Err(error) => {
                error!(?error, session=%self.session_id, "Failed to verify the host key");
                Err(ConnectionError::Internal)
            }
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        __session: &mut Session,
    ) -> Result<(), Self::Error> {
        let names = [connected_address, originator_address];
        let Some((place, waiting)) = self.accept(&channel, reply, &names, MAX_ADDRESS).await else {
            return Ok(());
        };
        let _ = self.event_tx.send(ClientHandlerEvent::ForwardedTcpIp(
            channel,
            place,
            ForwardedTcpIpParams {
                connected_address: connected_address.to_owned(),
                connected_port,
                originator_address: originator_address.to_owned(),
                originator_port,
            },
            waiting,
        ));
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<Msg>,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let names = [originator_address];
        let Some((place, waiting)) = self.accept(&channel, reply, &names, MAX_ADDRESS).await else {
            return Ok(());
        };
        let _ = self.event_tx.send(ClientHandlerEvent::X11(
            channel,
            place,
            originator_address.to_owned(),
            originator_port,
            waiting,
        ));
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let names = [socket_path];
        let Some((place, waiting)) = self.accept(&channel, reply, &names, MAX_SOCKET_PATH).await
        else {
            return Ok(());
        };
        let _ = self.event_tx.send(ClientHandlerEvent::ForwardedStreamlocal(
            channel,
            place,
            ForwardedStreamlocalParams {
                socket_path: socket_path.to_owned(),
            },
            waiting,
        ));
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some((place, waiting)) = self.accept(&channel, reply, &[], 0).await else {
            return Ok(());
        };
        let _ = self
            .event_tx
            .send(ClientHandlerEvent::ForwardedAgent(channel, place, waiting));
        Ok(())
    }
}

impl Drop for ClientHandler {
    fn drop(&mut self) {
        let _ = self.event_tx.send(ClientHandlerEvent::Disconnect);
        debug!(session=%self.session_id, "Dropped");
    }
}
