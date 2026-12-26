//! Warpgate: with `server::Config::window_adjust_on_receipt` off, reading a
//! channel gives the client no window back; only `Handle::grant_window` does.
//! The same for `client::Config` and what the server sends.

use std::sync::Arc;
use std::time::Duration;

use russh::keys::PublicKeyOrCertificate;
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelMsg, client};
use ssh_key::PrivateKey;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// The server's receive window, below the maximum packet size so that the
/// client's writable size is the window itself
const WINDOW: u32 = 1024;
const SENT: usize = 512;
const GRANT: u32 = 128;

/// Hands every opened channel and a session handle to the test
struct Server {
    opened: mpsc::UnboundedSender<(Channel<Msg>, server::Handle)>,
}

impl server::Handler for Server {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, _: &str) -> anyhow::Result<Auth> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        reply.accept().await;
        let _ = self.opened.send((channel, session.handle()));
        Ok(())
    }
}

struct Client;

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Lets the server act on what it has been handed, then makes sure the client
/// has processed everything the server sent before its ping reply
async fn settle(client: &client::Handle<Client>) -> anyhow::Result<()> {
    tokio::time::sleep(Duration::from_millis(50)).await;
    client.send_ping().await?;
    client.send_ping().await?;
    Ok(())
}

#[tokio::test]
async fn reading_gives_no_window_back_without_window_adjust_on_receipt() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let (server_io, client_io) = tokio::io::duplex(65536);
        let (opened_sender, mut opened) = mpsc::unbounded_channel();
        let mut config = server::Config::default();
        config.keys = vec![PrivateKey::random(
            &mut rand::rng(),
            ssh_key::Algorithm::Ed25519,
        )?];
        config.window_size = WINDOW;
        config.window_adjust_on_receipt = false;
        let (server, client) = tokio::join!(
            server::run_stream(
                Arc::new(config),
                server_io,
                Server {
                    opened: opened_sender
                }
            ),
            client::connect_stream(Arc::new(client::Config::default()), client_io, Client),
        );
        tokio::spawn(server?);
        let mut client = client?;
        assert!(client.authenticate_none("user").await?.success());

        let outgoing = client.channel_open_session().await?;
        let (mut incoming, handle) = opened.recv().await.expect("server is running");
        let id = incoming.id();
        let window = WINDOW as usize;
        assert_eq!(outgoing.writable_packet_size().await, window);

        outgoing.data_bytes(vec![0u8; SENT]).await?;
        let mut left = SENT;
        while left > 0 {
            match incoming.wait().await.expect("channel is open") {
                ChannelMsg::Data { data } => left -= data.len(),
                _ => continue,
            }
        }
        // The server has read every byte: its reads give nothing back.
        settle(&client).await?;
        assert_eq!(
            outgoing.writable_packet_size().await,
            window - SENT,
            "reading the channel gave the client window back"
        );

        // Only the grant does, and exactly by its amount.
        handle.grant_window(id, GRANT).expect("session is running");
        settle(&client).await?;
        assert_eq!(
            outgoing.writable_packet_size().await,
            window - SENT + GRANT as usize
        );

        // Nobody reads the channel any more: still nothing given back.
        drop(incoming);
        settle(&client).await?;
        assert_eq!(
            outgoing.writable_packet_size().await,
            window - SENT + GRANT as usize,
            "dropping the channel gave the client window back"
        );
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn a_client_gives_the_server_window_back_only_when_granted() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let (server_io, client_io) = tokio::io::duplex(65536);
        let (opened_sender, mut opened) = mpsc::unbounded_channel();
        let mut server_config = server::Config::default();
        server_config.keys = vec![PrivateKey::random(
            &mut rand::rng(),
            ssh_key::Algorithm::Ed25519,
        )?];
        let mut config = client::Config::default();
        config.window_size = WINDOW;
        config.window_adjust_on_receipt = false;
        let (server, client) = tokio::join!(
            server::run_stream(
                Arc::new(server_config),
                server_io,
                Server {
                    opened: opened_sender
                }
            ),
            client::connect_stream(Arc::new(config), client_io, Client),
        );
        tokio::spawn(server?);
        let mut client = client?;
        assert!(client.authenticate_none("user").await?.success());

        let mut incoming = client.channel_open_session().await?;
        let (outgoing, _handle) = opened.recv().await.expect("server is running");
        let id = incoming.id();
        let window = WINDOW as usize;

        // The whole window, on both streams; the reads give nothing back.
        outgoing.data_bytes(vec![0u8; window / 2]).await?;
        outgoing.extended_data_bytes(1, vec![0u8; window / 2]).await?;
        let mut left = window;
        while left > 0 {
            match incoming.wait().await.expect("channel is open") {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                    left -= data.len()
                }
                _ => continue,
            }
        }
        settle(&client).await?;
        assert_eq!(outgoing.writable_packet_size().await, 0);

        client.grant_window(id, GRANT).expect("session is running");
        settle(&client).await?;
        assert_eq!(outgoing.writable_packet_size().await, GRANT as usize);

        // Nobody reads the channel any more: its data is dropped, and the
        // server is not left waiting for window.
        drop(incoming);
        outgoing.data_bytes(vec![0u8; 4 * window]).await?;
        Ok(())
    })
    .await?
}
