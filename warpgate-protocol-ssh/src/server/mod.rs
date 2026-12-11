mod channel_registry;
mod channel_writer;
mod event_intake;
mod exec_recording;
mod russh_handler;
mod service_output;
mod session;
mod session_handle;
mod target_menu;
use std::borrow::Cow;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};
use futures::FutureExt;
use futures::future::BoxFuture;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::{MethodKind, MethodSet, Preferred};
pub use russh_handler::{ChannelInputs, ServerHandler};
pub use session::ServerSession;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc::unbounded_channel;
use tracing::*;
use warpgate_common::ListenEndpoint;
use warpgate_common::helpers::net::accept_loop;
use warpgate_common::helpers::unidentified::{
    MAX_UNIDENTIFIED_PER_SOURCE, UnidentifiedGate, UnidentifiedGuard,
    global_cap_for_open_file_limit, open_file_soft_limit,
};
use warpgate_core::{Services, State, UserSessionStateInit};
use warpgate_db_entities::Parameters;

use crate::keys::load_host_keys;
use crate::server::session_handle::SSHSessionHandle;

#[derive(Clone)]
struct RusshConfigInit {
    keys: Vec<PrivateKey>,
}

pub async fn bind_server(
    services: Services,
    address: ListenEndpoint,
    proxy_protocol: bool,
) -> Result<BoxFuture<'static, Result<()>>> {
    let russh_config_init = Arc::new({
        RusshConfigInit {
            keys: load_host_keys(&services.db).await?,
        }
    });

    let listener = address.tcp_accept_stream().await?;
    // Refuses to start when the open-file limit is too low to cap connections that have not identified.
    let gate = unidentified_gate()?;

    Ok(async move {
        accept_loop(
            "SSH connection",
            listener,
            proxy_protocol,
            move |stream, remote_address| {
                let russh_config_init = russh_config_init.clone();
                let services = services.clone();
                let gate = gate.clone();
                async move {
                    _handle_connection(services, russh_config_init, &gate, stream, remote_address)
                        .await
                }
            },
        )
        .await;
        Ok(())
    }
    .boxed())
}

/// How long a client has, from the moment Warpgate starts the SSH protocol on its
/// connection, to send its identification line (`SSH-2.0-...`). Separate from, and much
/// shorter than, `inactivity_timeout`, which also covers an admin-approval hold: a client
/// that has not identified has nothing to wait for. GHSA-crrq-jm9w-rv67.
const IDENTIFICATION_TIMEOUT: Duration = Duration::from_secs(10);

/// The gate on connections waiting for their identification line: a process-wide cap sized
/// from the open-file limit and a per-source cap (warpgate_common::helpers::unidentified).
/// Set once, when the first SSH listener binds.
static UNIDENTIFIED: OnceLock<Arc<UnidentifiedGate>> = OnceLock::new();

fn unidentified_gate() -> Result<Arc<UnidentifiedGate>> {
    if let Some(gate) = UNIDENTIFIED.get() {
        return Ok(gate.clone());
    }
    let soft_limit = open_file_soft_limit().context("reading the open-file limit")?;
    let cap = global_cap_for_open_file_limit(soft_limit)?;
    info!(
        open_file_limit = soft_limit,
        unidentified_cap = cap,
        unidentified_per_source = MAX_UNIDENTIFIED_PER_SOURCE,
        "SSH connections waiting to identify are capped"
    );
    Ok(UNIDENTIFIED
        .get_or_init(|| UnidentifiedGate::new(cap, MAX_UNIDENTIFIED_PER_SOURCE))
        .clone())
}

/// Runs `identify` (the SSH protocol up to the client's identification line) under
/// `deadline`, holding `slot` until it finishes either way.
async fn identified_within<T, E, F, G>(slot: G, deadline: Duration, identify: F) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
    E: Into<anyhow::Error>,
{
    let result = tokio::time::timeout(deadline, identify).await;
    drop(slot);
    match result {
        Ok(inner) => inner.map_err(Into::into),
        Err(_) => Err(anyhow::anyhow!(
            "the client sent no SSH identification line within {deadline:?}"
        )),
    }
}

async fn _handle_connection(
    services: Services,
    russh_config_init: Arc<RusshConfigInit>,
    gate: &Arc<UnidentifiedGate>,
    stream: TcpStream,
    remote_address: SocketAddr,
) -> Result<()> {
    // Taken before anything is allocated for the connection and held by its protocol task
    // until the client has identified (or the task ends any other way). At the cap the
    // connection is closed at once; the gate logs refusals at a bounded rate.
    let Some(slot) = gate.admit(remote_address.ip()) else {
        return Ok(());
    };

    let (session_handle, session_handle_rx) = SSHSessionHandle::new();

    // A second descriptor on the client socket. Everything else Warpgate can
    // say to a client goes through russh, which cannot act on any of it while
    // its loop is parked in a write the client never drains; `shutdown(2)`
    // through this descriptor fails that write from underneath.
    let client_socket = std::net::TcpStream::from(stream.as_fd().try_clone_to_owned()?);

    let (server_handle, wrapped_stream) = State::register_user_session_with_stream(
        &services.state,
        crate::PROTOCOL_NAME,
        UserSessionStateInit {
            remote_address: Some(remote_address),
            handle: Box::new(session_handle),
        },
        stream,
    )
    .await
    .context("registering session")?;

    let id = server_handle.lock().await.user_session_id();

    let (event_tx, event_rx) = unbounded_channel();

    let banner = {
        let db = &services.db;
        // Normalize line endings for terminal display.
        Parameters::Entity::get(db)
            .await?
            .banner_text()
            .map(|text| format!("{}\r\n", text.replace("\r\n", "\n").replace('\n', "\r\n")))
    };

    // A channel whose target takes none of its input for this long is closed;
    // the connection's other channels carry on. Zero means the longer
    // `inactivity_timeout` instead of no limit.
    let channel_stall_timeout = {
        let config = services.config.lock().await;
        let ssh = &config.store.ssh;
        if ssh.channel_stall_timeout.is_zero() {
            ssh.inactivity_timeout
        } else {
            ssh.channel_stall_timeout
        }
    };
    let channel_inputs = ChannelInputs::default();
    let handler = ServerHandler::new(
        event_tx,
        banner,
        channel_stall_timeout,
        channel_inputs.clone(),
    );

    let session = match ServerSession::start(
        remote_address,
        &services,
        server_handle,
        session_handle_rx,
        event_rx,
        channel_inputs,
        client_socket,
    )
    .await
    {
        Ok(session) => session,
        Err(error) => {
            error!(%error, "Error setting up session");
            return Err(error);
        }
    };

    let russh_config = {
        let config = services.config.lock().await;

        russh::server::Config {
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            inactivity_timeout: Some(
                config.store.ssh.inactivity_timeout
                // There is no traffic during admin approval hold that would
                // reset the inactivity timer, so the timeout needs to be at least that long
                + services.admin_approval_timeout().await?
                // Extra time for the "closing due to inactivity" message to be sent
                + Duration::from_secs(10),
            ),
            keepalive_interval: config.store.ssh.keepalive_interval,
            methods: get_allowed_auth_methods(&services).await?,
            keys: russh_config_init.keys.clone(),
            event_buffer_size: 100,
            nodelay: true,
            preferred: Preferred {
                key: Cow::Borrowed(&[
                    Algorithm::Ed25519,
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha512),
                    },
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha256),
                    },
                    Algorithm::Rsa { hash: None },
                ]),
                ..<_>::default()
            },
            ..<_>::default()
        }
    };

    let russh_config = Arc::new(russh_config);

    tokio::task::Builder::new()
        .name(&format!("SSH {id} session"))
        .spawn(session)?;

    tokio::task::Builder::new()
        .name(&format!("SSH {id} protocol"))
        .spawn(_run_stream(russh_config, wrapped_stream, handler, slot))?;

    Ok(())
}

async fn _run_stream<R>(
    config: Arc<russh::server::Config>,
    socket: R,
    handler: ServerHandler,
    slot: UnidentifiedGuard,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ret = async move {
        // run_stream returns once the client's identification line is read.
        let session = identified_within(
            slot,
            IDENTIFICATION_TIMEOUT,
            russh::server::run_stream(config, socket, handler),
        )
        .await?;
        session.await?;
        Ok(())
    }
    .await;

    if let Err(ref error) = ret {
        error!(%error, "Session failed");
    }

    ret
}

pub async fn get_allowed_auth_methods(services: &Services) -> Result<MethodSet> {
    let parameters = {
        let db = &services.db;
        Parameters::Entity::get(db).await?
    };

    let mut methods_vec: Vec<MethodKind> = Vec::new();
    if parameters.ssh_client_auth_publickey {
        methods_vec.push(MethodKind::PublicKey);
    }
    if parameters.ssh_client_auth_password {
        methods_vec.push(MethodKind::Password);
    }
    if parameters.ssh_client_auth_keyboard_interactive {
        methods_vec.push(MethodKind::KeyboardInteractive);
    }

    if methods_vec.is_empty() {
        warn!(
            "All SSH authentication methods are disabled in parameters. Enabling all methods as fallback."
        );
        methods_vec = vec![
            MethodKind::PublicKey,
            MethodKind::Password,
            MethodKind::KeyboardInteractive,
        ];
    }

    Ok(MethodSet::from(&methods_vec[..]))
}

#[cfg(test)]
mod tests {
    use std::net::Shutdown;
    use std::os::fd::AsFd;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc::unbounded_channel;
    use warpgate_common::helpers::unidentified::UnidentifiedGate;

    use super::identified_within;
    use crate::server::{ChannelInputs, ServerHandler};

    /// A server socket whose client has sent `sent` and then stalls, holding the connection open.
    async fn stalled_client(sent: &'static [u8]) -> (TcpStream, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(sent).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    fn handler() -> ServerHandler {
        let (event_tx, _event_rx) = unbounded_channel();
        ServerHandler::new(
            event_tx,
            None,
            Duration::from_secs(60),
            ChannelInputs::default(),
        )
    }

    fn config() -> Arc<russh::server::Config> {
        Arc::new(russh::server::Config::default())
    }

    /// GHSA-crrq-jm9w-rv67: a client that sends part of an identification line and stalls is
    /// dropped at the deadline, not after the inactivity timeout, and frees its slot.
    #[tokio::test]
    async fn a_client_that_never_identifies_is_dropped_at_the_deadline_and_frees_its_slot() {
        let gate = UnidentifiedGate::new(1, 1);
        let (server, client) = stalled_client(b"SSH-2.0-").await;
        let source = server.peer_addr().unwrap().ip();
        let slot = gate.admit(source).unwrap();
        assert_eq!(gate.available(), 0);
        let started = Instant::now();
        let result = identified_within(
            slot,
            Duration::from_millis(300),
            russh::server::run_stream(config(), server, handler()),
        )
        .await;
        assert!(
            result.is_err(),
            "a client that never identifies must not get a session"
        );
        let error = result.err().unwrap();
        assert!(
            error.to_string().contains("no SSH identification line"),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(gate.available(), 1);
        assert_eq!(gate.held_by(source), 0);
        client.abort();
    }

    /// A client that sends its identification line in time is not cut off, and frees its slot.
    #[tokio::test]
    async fn a_client_that_identifies_in_time_is_not_cut_off() {
        let gate = UnidentifiedGate::new(1, 1);
        let (server, client) = stalled_client(b"SSH-2.0-test\r\n").await;
        let source = server.peer_addr().unwrap().ip();
        let slot = gate.admit(source).unwrap();
        let result = identified_within(
            slot,
            Duration::from_secs(5),
            russh::server::run_stream(config(), server, handler()),
        )
        .await;
        if let Err(error) = &result {
            assert!(
                !error.to_string().contains("no SSH identification line"),
                "{error}"
            );
        }
        assert_eq!(gate.available(), 1);
        client.abort();
    }

    /// Fill the cap with stalled clients from one source and from several; once they time
    /// out, every slot is free again and a fresh connection is admitted.
    #[tokio::test]
    async fn a_full_gate_admits_again_once_its_stalled_clients_time_out() {
        let gate = UnidentifiedGate::new(4, 2);
        let mut clients = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (server, client) = stalled_client(b"S").await;
            clients.push(client);
            let source = server.peer_addr().unwrap().ip();
            // All test clients share 127.0.0.1: the per-source cap of 2 refuses the third.
            let Some(slot) = gate.admit(source) else {
                assert_eq!(gate.held_by(source), 2);
                continue;
            };
            tasks.push(tokio::spawn(identified_within(
                slot,
                Duration::from_millis(300),
                russh::server::run_stream(config(), server, handler()),
            )));
        }
        assert_eq!(tasks.len(), 2);
        let other_source = "192.0.2.7".parse().unwrap();
        let _other_a = gate.admit(other_source).unwrap();
        let _other_b = gate.admit(other_source).unwrap();
        assert!(
            gate.admit("192.0.2.8".parse().unwrap()).is_none(),
            "the process cap is full"
        );
        for task in tasks {
            assert!(task.await.unwrap().is_err());
        }
        let loopback = "127.0.0.1".parse().unwrap();
        assert_eq!(gate.held_by(loopback), 0);
        assert!(gate.admit(loopback).is_some());
        for client in clients {
            client.abort();
        }
    }

    /// A write parked on a peer that never reads must fail once the duplicate
    /// descriptor is shut down; that wake-up is what ends a stalled client.
    #[tokio::test]
    async fn shutdown_through_duplicate_fd_releases_parked_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let dup = std::net::TcpStream::from(server.as_fd().try_clone_to_owned().unwrap());

        let writer = tokio::spawn(async move {
            let chunk = vec![0u8; 65536];
            loop {
                if let Err(e) = server.write_all(&chunk).await {
                    return e;
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(!writer.is_finished(), "write never parked");

        dup.shutdown(Shutdown::Both).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), writer)
            .await
            .expect("write still parked after shutdown")
            .unwrap();
    }
}
