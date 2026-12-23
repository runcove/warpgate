use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::{Stream, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, error, warn};

use super::proxy_protocol::remote_address;

/// A connection that sends nothing for this long after accept() or PROXY header
/// is assumed to be a port knock / LB test
const KNOCK_TIMEOUT: Duration = Duration::from_millis(1000);

/// How long a server-first protocol waits for a knock to close: a client of
/// such a protocol sends nothing until it has the greeting, so every
/// connection pays this wait in full. A health check that connects and closes
/// at once has its FIN in by now on a local network.
const SERVER_FIRST_KNOCK_TIMEOUT: Duration = Duration::from_millis(10);

/// Which side of the protocol sends the first byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstSpeaker {
    /// The client speaks first (SSH, PostgreSQL, RDP): a real client sends data
    /// within the knock timeout, so waiting for it costs it nothing.
    Client,
    /// The server speaks first (MySQL, VNC): a real client waits for the
    /// server's greeting, so the knock check only looks for a close that has
    /// already arrived, within a few milliseconds.
    Server,
}

impl FirstSpeaker {
    const fn knock_timeout(self) -> Duration {
        match self {
            FirstSpeaker::Client => KNOCK_TIMEOUT,
            FirstSpeaker::Server => SERVER_FIRST_KNOCK_TIMEOUT,
        }
    }
}

/// Limit for concurrent connection setup tasks
pub fn connection_setup_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(4096))
}

/// Run a listener (possibly hadling PROXY) and spawn a handler task
/// for each connection.
pub async fn accept_loop<S, F, Fut>(
    tokio_task_name: &str,
    mut listener: S,
    proxy_protocol: bool,
    first_speaker: FirstSpeaker,
    handler: F,
) where
    S: Stream<Item = TcpStream> + Unpin,
    F: Fn(TcpStream, SocketAddr) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let setups = connection_setup_slots();
    loop {
        let Ok(setup_slot) = setups.clone().acquire_owned().await else {
            // never happens
            return;
        };
        let Some(mut stream) = listener.next().await else {
            return;
        };
        let handler = handler.clone();
        let spawned = tokio::task::Builder::new()
            .name(tokio_task_name)
            .spawn(async move {
                let Some(remote_address) =
                    accept_client(&mut stream, proxy_protocol, first_speaker).await
                else {
                    return;
                };
                drop(setup_slot);
                if let Err(error) = handler(stream, remote_address).await {
                    error!(%error, "Connection handling failed");
                }
            });
        if let Err(error) = spawned {
            error!(%error, "Failed to spawn a connection task");
        }
    }
}

/// Connection setup for a freshly accept()'ed stream. If proxy_protocol
/// is on, reads the header.
///
/// Returns None if the connection was a port knock
pub async fn accept_client(
    stream: &mut TcpStream,
    proxy_protocol: bool,
    first_speaker: FirstSpeaker,
) -> Option<SocketAddr> {
    let _ = stream.set_nodelay(true);

    // With PROXY protocol on, the proxy speaks first whatever the protocol.
    let knock_timeout = if proxy_protocol {
        KNOCK_TIMEOUT
    } else {
        first_speaker.knock_timeout()
    };
    if is_closed(stream, knock_timeout).await {
        return None;
    }

    let address = match remote_address(stream, proxy_protocol).await {
        Ok(address) => address,
        Err(error) => {
            warn!(%error, "Failed to read PROXY protocol header");
            return None;
        }
    };

    // A HAProxy health check sends the header and closes the connection.
    // Its FIN arrives together with the header, so we don't need to wait
    if proxy_protocol && is_closed(stream, Duration::ZERO).await {
        return None;
    }

    Some(address)
}

/// Wait for up to `budget` for the stream to send something
/// If it sends nothing, assume it is a knock and return true
async fn is_closed(stream: &TcpStream, budget: Duration) -> bool {
    let mut buf = [0u8; 1];
    match timeout(budget, stream.peek(&mut buf)).await {
        // Closed
        Ok(Ok(0) | Err(_)) => {
            debug!("Client closed connection immediately");
            true
        }
        // Data or still open
        Ok(Ok(_)) | Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;

    const V1_HEADER: &[u8] = b"PROXY TCP4 1.2.3.4 5.6.7.8 1111 2222\r\n";

    /// Runs `accept_client` against a client that writes `payload` and then hangs up
    /// unless `keep_open` holds it.
    async fn accept(payload: &'static [u8], keep_open: bool) -> Option<SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(payload).await.unwrap();
            stream.flush().await.unwrap();
            if keep_open {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        let (mut stream, _) = listener.accept().await.unwrap();
        let result = accept_client(&mut stream, true, FirstSpeaker::Client).await;
        client.abort();
        result
    }

    /// A health check behind `send-proxy` sends a complete header and closes.
    #[tokio::test]
    async fn header_then_close_is_a_knock() {
        assert_eq!(accept(V1_HEADER, false).await, None);
    }

    #[tokio::test]
    async fn header_then_protocol_data_is_a_client() {
        let payload = b"PROXY TCP4 1.2.3.4 5.6.7.8 1111 2222\r\nSSH-2.0-Test\r\n";
        assert!(accept(payload, true).await.is_some());
    }

    /// A client that has nothing to say yet (server-speaks-first protocols).
    #[tokio::test]
    async fn header_then_silence_is_a_client() {
        assert!(accept(V1_HEADER, true).await.is_some());
    }

    #[tokio::test]
    async fn bare_connect_and_close_is_a_knock() {
        assert_eq!(accept(b"", false).await, None);
    }

    /// Runs `accept_client` without PROXY protocol against a client that
    /// connects, says nothing, and hangs up after `close_after` (never, if
    /// `None`). Returns the result and how long `accept_client` took.
    async fn accept_silent(
        first_speaker: FirstSpeaker,
        close_after: Option<Duration>,
    ) -> (Option<SocketAddr>, Duration) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let stream = TcpStream::connect(address).await.unwrap();
            tokio::time::sleep(close_after.unwrap_or(Duration::from_secs(5))).await;
            drop(stream);
        });

        let (mut stream, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let result = accept_client(&mut stream, false, first_speaker).await;
        let took = started.elapsed();
        client.abort();
        (result, took)
    }

    /// A MySQL or VNC client waits for the server's greeting, so the knock
    /// check must not hold it for the knock timeout first.
    #[tokio::test]
    async fn silent_client_of_a_server_first_protocol_is_not_held() {
        let (result, took) = accept_silent(FirstSpeaker::Server, None).await;
        assert!(result.is_some());
        assert!(
            took < Duration::from_millis(500),
            "a server-first client waited {took:?} before its greeting"
        );
    }

    /// A health check that connects and closes at once is still a knock for a
    /// server-first protocol.
    #[tokio::test]
    async fn connect_and_close_is_a_knock_for_a_server_first_protocol() {
        let (result, _) = accept_silent(FirstSpeaker::Server, Some(Duration::ZERO)).await;
        assert_eq!(result, None);
    }

    /// For a client-first protocol the check still waits: a knock that closes
    /// after a pause is not taken for a client.
    #[tokio::test]
    async fn slow_close_is_a_knock_for_a_client_first_protocol() {
        let (result, _) =
            accept_silent(FirstSpeaker::Client, Some(Duration::from_millis(200))).await;
        assert_eq!(result, None);
    }
}
