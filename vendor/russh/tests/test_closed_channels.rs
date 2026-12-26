//! Warpgate: a channel this side closed is forgotten, in both roles. Whoever
//! still reads it sees its end, and nothing of it stays with the connection.

use std::sync::Arc;
use std::time::Duration;

use russh::keys::PublicKeyOrCertificate;
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelMsg, client};
use ssh_key::PrivateKey;
use tokio::sync::mpsc;
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(10);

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

type Opened = mpsc::UnboundedReceiver<(Channel<Msg>, server::Handle)>;

async fn connect() -> anyhow::Result<(client::Handle<Client>, Opened)> {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (opened, channels) = mpsc::unbounded_channel();
    let mut config = server::Config::default();
    config.keys = vec![PrivateKey::random(
        &mut rand::rng(),
        ssh_key::Algorithm::Ed25519,
    )?];
    tokio::spawn(async move {
        server::run_stream(Arc::new(config), far, Server { opened })
            .await?
            .await
    });
    let mut client = client::connect_stream(Arc::default(), near, Client).await?;
    assert!(client.authenticate_none("user").await?.success());
    Ok((client, channels))
}

/// Reads until the channel's end, which must come
async fn ends<S: From<(russh::ChannelId, ChannelMsg)> + Send + Sync + 'static>(
    channel: &mut Channel<S>,
) {
    timeout(PATIENCE, async { while channel.wait().await.is_some() {} })
        .await
        .expect("the closed channel is kept");
}

#[tokio::test]
async fn a_client_forgets_a_channel_it_closed() -> anyhow::Result<()> {
    let (client, _opened) = connect().await?;
    let mut channel = client.channel_open_session().await?;
    channel.close().await?;
    ends(&mut channel).await;
    Ok(())
}

#[tokio::test]
async fn a_server_forgets_a_channel_it_closed() -> anyhow::Result<()> {
    let (client, mut opened) = connect().await?;
    let mut channel = client.channel_open_session().await?;
    let (mut accepted, handle) = opened.recv().await.expect("a channel");
    assert!(handle.close(accepted.id()).await.is_ok());
    ends(&mut accepted).await;
    ends(&mut channel).await;
    Ok(())
}
