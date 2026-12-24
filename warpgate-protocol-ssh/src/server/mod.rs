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
use tokio::sync::watch;
use tracing::*;
use warpgate_common::ListenEndpoint;
use warpgate_common::helpers::net::{FirstSpeaker, accept_loop};
use warpgate_common::helpers::unidentified::{
    MAX_UNIDENTIFIED_PER_SOURCE, UnidentifiedGate, global_cap_for_open_file_limit,
    open_file_soft_limit,
};
use warpgate_core::{Services, State, UserSessionStateInit};
use warpgate_db_entities::Parameters;

use crate::keys::load_host_keys;
use crate::server::russh_handler::{IpBlockCheck, PreAuth, PreAuthPhase};
use crate::server::session_handle::SSHSessionHandle;

/// Key exchanges the server offers. The finite-field Diffie-Hellman groups
/// (group14 to group18 and group-exchange), which russh offers by default, are
/// left out: each costs hundreds of milliseconds of CPU per handshake, before
/// the client has authenticated. Every current client supports one of these.
const SERVER_KEX_ORDER: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::CURVE25519,
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::ECDH_SHA2_NISTP256,
    russh::kex::ECDH_SHA2_NISTP384,
    russh::kex::ECDH_SHA2_NISTP521,
    russh::kex::EXTENSION_SUPPORT_AS_SERVER,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

fn server_preferred() -> Preferred {
    Preferred {
        kex: Cow::Borrowed(SERVER_KEX_ORDER),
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
    }
}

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
            FirstSpeaker::Client,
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

/// How long a client has, from its identification line, to authenticate. One bound for key
/// exchange and authentication together, as sshd's `LoginGraceTime` (also two minutes): OpenSSH
/// asks a first-time user to confirm the host key inside key exchange, so a short key-exchange
/// bound would cut people who are only reading a fingerprint. It follows
/// `IDENTIFICATION_TIMEOUT` (GHSA-crrq-jm9w-rv67) and is much shorter than
/// `inactivity_timeout`. The admin approval hold is not inside this bound: it starts after
/// authentication has succeeded.
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(120);

/// Most channels open at once on one client connection: russh sizes its re-key buffer limit
/// from all open channels' windows, so this bounds that limit.
const MAX_CHANNELS: usize = 256;

/// Time added to the web-approval waits when the pre-authentication bound is extended to
/// cover them: the round trips around them and the attempt after the last.
const WEB_APPROVAL_SLACK: Duration = Duration::from_secs(120);

/// How long the phase before authentication may take. The connection keeps its slot in the
/// unidentified-connection gate until authentication succeeds, and is cut at the bound.
#[derive(Clone, Copy, Debug)]
struct PreAuthDeadlines {
    /// From identification to authentication.
    pre_auth: Duration,
    /// The extension: from the moment a web-approval round begins, at least this long is
    /// allowed, so a wait on a person is not cut. A username is enough to start a round, so
    /// at most `MAX_WEB_APPROVAL_PER_SOURCE` connections per source (an IPv4 address or an
    /// IPv6 /64) hold the extension at once; the others keep `pre_auth`.
    web_approval: Duration,
}

impl PreAuthDeadlines {
    fn for_web_auth_wait(web_auth_wait: Duration) -> Self {
        Self {
            pre_auth: PRE_AUTH_TIMEOUT,
            web_approval: web_auth_wait
                .saturating_mul(u32::from(session::MAX_WEB_AUTH_WAITS))
                .saturating_add(WEB_APPROVAL_SLACK),
        }
    }
}

/// Runs `session` to its end, but cuts the connection if authentication takes longer than
/// `deadlines` allow. `phase` follows the handler and the session: entering a web-approval
/// round makes the remaining bound at least `deadlines.web_approval`, and once it is `Done`
/// the session runs without a bound here.
///
/// russh runs the session in a task of its own, which dropping `session` does not stop. The
/// cut is `shutdown(2)` through `cut`, the client socket descriptor that `ServerSession`
/// also holds (so a connection has two descriptors, not three): it fails the task's pending
/// read or write wherever it is parked, including mid key exchange, and the task's end drops
/// the handler and with it the slot.
async fn run_within_pre_auth<F, E>(
    session: F,
    deadlines: PreAuthDeadlines,
    mut phase: watch::Receiver<PreAuthPhase>,
    cut: Arc<std::net::TcpStream>,
) -> Result<()>
where
    F: std::future::Future<Output = std::result::Result<(), E>>,
    E: Into<anyhow::Error>,
{
    let mut cut = Some(cut);
    tokio::pin!(session);
    let mut deadline = tokio::time::Instant::now() + deadlines.pre_auth;
    let mut extended = false;
    loop {
        // Read on every pass, the first included: a phase already past key exchange gets
        // its bound at once.
        let current = *phase.borrow_and_update();
        if current == PreAuthPhase::Done {
            drop(cut.take());
            return session.await.map_err(Into::into);
        }
        if current >= PreAuthPhase::WebApproval && !extended {
            extended = true;
            deadline = deadline.max(tokio::time::Instant::now() + deadlines.web_approval);
        }
        tokio::select! {
            result = &mut session => return result.map_err(Into::into),
            () = tokio::time::sleep_until(deadline) => {
                if let Some(cut) = cut.take() {
                    let _ = cut.shutdown(std::net::Shutdown::Both);
                }
                return Err(anyhow::anyhow!("the client did not authenticate in time"));
            }
            changed = phase.changed() => {
                if changed.is_err() {
                    drop(cut.take());
                    return session.await.map_err(Into::into);
                }
            }
        }
    }
}

/// The gate on connections that have not authenticated: a process-wide cap sized from the
/// open-file limit and a per-source cap (warpgate_common::helpers::unidentified). A
/// connection holds its slot from accept until authentication succeeds. Set once, when the
/// first SSH listener binds.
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
        "SSH connections that have not authenticated are capped"
    );
    Ok(UNIDENTIFIED
        .get_or_init(|| UnidentifiedGate::new(cap, MAX_UNIDENTIFIED_PER_SOURCE))
        .clone())
}

/// Runs `identify` (the SSH protocol up to the client's identification line) under
/// `deadline`. Whatever `identify` owns, including the connection's gate slot, is freed
/// when it times out.
async fn identified_within<T, E, F>(deadline: Duration, identify: F) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
    E: Into<anyhow::Error>,
{
    match tokio::time::timeout(deadline, identify).await {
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
    // Taken before anything is allocated for the connection and held by its handler until
    // the client has authenticated (or the connection ends any other way). At the cap the
    // connection is closed at once; the gate logs refusals at a bounded rate.
    let Some(slot) = gate.admit(remote_address.ip()) else {
        return Ok(());
    };

    let (session_handle, session_handle_rx) = SSHSessionHandle::new();

    // A second descriptor on the client socket (so a connection holds two). Everything
    // else Warpgate can say to a client goes through russh, which cannot act on any of it
    // while its loop is parked in a write the client never drains; `shutdown(2)` through
    // this descriptor fails that write from underneath. The session uses it at teardown and
    // the pre-authentication deadline uses it to cut a login past its bound; the deadline lets go
    // of its share at login.
    let client_socket = Arc::new(std::net::TcpStream::from(
        stream.as_fd().try_clone_to_owned()?,
    ));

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
    let (pre_auth, pre_auth_phase) = PreAuth::new(slot);
    let mut handler = ServerHandler::new(
        event_tx,
        banner,
        channel_stall_timeout,
        channel_inputs.clone(),
    );
    let pre_auth_signal = pre_auth.signal();
    handler.pre_auth = Some(pre_auth);
    handler.ip_block = Some(IpBlockCheck {
        login_protection: services.login_protection.clone(),
        ip: remote_address.ip(),
    });

    let session = match ServerSession::start(
        remote_address,
        &services,
        server_handle,
        session_handle_rx,
        event_rx,
        channel_inputs,
        client_socket.clone(),
        pre_auth_signal,
    )
    .await
    {
        Ok(session) => session,
        Err(error) => {
            error!(%error, "Error setting up session");
            return Err(error);
        }
    };

    let deadlines = PreAuthDeadlines::for_web_auth_wait(
        services.config.lock().await.store.ssh.web_auth_wait_timeout,
    );

    let russh_config = {
        let config = services.config.lock().await;

        // `Config` is `#[non_exhaustive]` from russh 0.66, so set fields on the default.
        let mut russh_config = russh::server::Config::default();
        russh_config.auth_rejection_time = Duration::from_secs(1);
        russh_config.auth_rejection_time_initial = Some(Duration::from_secs(0));
        russh_config.inactivity_timeout = Some(
            config.store.ssh.inactivity_timeout
            // There is no traffic during admin approval hold that would
            // reset the inactivity timer, so the timeout needs to be at least that long
            + services.admin_approval_timeout().await?
            // Extra time for the "closing due to inactivity" message to be sent
            + Duration::from_secs(10),
        );
        russh_config.keepalive_interval = config.store.ssh.keepalive_interval;
        russh_config.methods = get_allowed_auth_methods(&services).await?;
        russh_config.keys = russh_config_init.keys.clone();
        russh_config.event_buffer_size = 100;
        russh_config.max_channels = MAX_CHANNELS;
        russh_config.nodelay = true;
        russh_config.preferred = server_preferred();
        russh_config
    };

    let russh_config = Arc::new(russh_config);

    tokio::task::Builder::new()
        .name(&format!("SSH {id} session"))
        .spawn(session)?;

    tokio::task::Builder::new()
        .name(&format!("SSH {id} protocol"))
        .spawn(_run_stream(
            russh_config,
            wrapped_stream,
            handler,
            pre_auth_phase,
            deadlines,
            client_socket,
        ))?;

    Ok(())
}

async fn _run_stream<R>(
    config: Arc<russh::server::Config>,
    socket: R,
    handler: ServerHandler,
    pre_auth_phase: watch::Receiver<PreAuthPhase>,
    deadlines: PreAuthDeadlines,
    pre_auth_cut: Arc<std::net::TcpStream>,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ret = async move {
        // run_stream returns once the client's identification line is read. The handler
        // holds the gate slot until authentication succeeds, and the session task keeps
        // running after a deadline cut only until its socket fails.
        let session = identified_within(
            IDENTIFICATION_TIMEOUT,
            russh::server::run_stream(config, socket, handler),
        )
        .await?;
        run_within_pre_auth(session, deadlines, pre_auth_phase, pre_auth_cut).await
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
    use tokio::sync::watch;
    use warpgate_common::helpers::unidentified::{UnidentifiedGate, UnidentifiedGuard};

    use super::{PreAuthDeadlines, identified_within, run_within_pre_auth};
    use crate::server::russh_handler::{PreAuth, PreAuthPhase, ServerHandlerEvent};
    use crate::server::{ChannelInputs, ServerHandler};

    /// A server socket whose client has sent `sent` and then sends nothing more, holding the connection open.
    async fn idle_client(sent: &'static [u8]) -> (TcpStream, tokio::task::JoinHandle<()>) {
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

    /// The slot of a cut connection is freed when its session task ends, a moment after the cut.
    async fn assert_slot_freed(gate: &Arc<UnidentifiedGate>, source: std::net::IpAddr) {
        for _ in 0..100 {
            if gate.available() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(gate.available(), 1, "the slot was not freed");
        assert_eq!(gate.held_by(source), 0);
        assert!(gate.admit(source).is_some());
    }

    /// A client that sends `sent`, then one more byte of a never-finished packet every 50 ms,
    /// so the connection is never quiet but never completes a packet.
    async fn trickling_client(sent: &'static [u8]) -> (TcpStream, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(sent).await.unwrap();
            // A packet length of 256, then the packet one byte at a time.
            for byte in [0u8, 0, 1, 0].into_iter().chain(std::iter::repeat(0u8)) {
                if stream.write_all(&[byte]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// A connected socket for tests that never cut it.
    async fn unused_socket() -> Arc<std::net::TcpStream> {
        let (server, _client) = idle_client(b"").await;
        Arc::new(std::net::TcpStream::from(
            server.as_fd().try_clone_to_owned().unwrap(),
        ))
    }

    /// A handler that holds `slot` until authentication, as in `_handle_connection`.
    fn new_handler(slot: UnidentifiedGuard) -> (ServerHandler, watch::Receiver<PreAuthPhase>) {
        let (handler, phase, _events) = new_handler_with_events(slot);
        (handler, phase)
    }

    /// As [`new_handler`], and the events the handler sends toward the session.
    fn new_handler_with_events(
        slot: UnidentifiedGuard,
    ) -> (
        ServerHandler,
        watch::Receiver<PreAuthPhase>,
        tokio::sync::mpsc::UnboundedReceiver<ServerHandlerEvent>,
    ) {
        let (event_tx, event_rx) = unbounded_channel();
        let mut handler = ServerHandler::new(
            event_tx,
            None,
            Duration::from_secs(60),
            ChannelInputs::default(),
        );
        let (pre_auth, phase) = PreAuth::new(slot);
        handler.pre_auth = Some(pre_auth);
        (handler, phase, event_rx)
    }

    fn deadlines(pre_auth_ms: u64, web_approval_ms: u64) -> PreAuthDeadlines {
        PreAuthDeadlines {
            pre_auth: Duration::from_millis(pre_auth_ms),
            web_approval: Duration::from_millis(web_approval_ms),
        }
    }

    /// Identifies a client that has sent its identification line, and returns its running
    /// session, with the slot held by its handler, and the descriptor that cuts it.
    async fn identified_session(
        gate: &Arc<UnidentifiedGate>,
        server: TcpStream,
    ) -> (
        impl std::future::Future<Output = Result<(), anyhow::Error>> + use<>,
        watch::Receiver<PreAuthPhase>,
        Arc<std::net::TcpStream>,
    ) {
        let cut = Arc::new(std::net::TcpStream::from(
            server.as_fd().try_clone_to_owned().unwrap(),
        ));
        let slot = gate.admit(server.peer_addr().unwrap().ip()).unwrap();
        let (handler, phase) = new_handler(slot);
        let session = identified_within(
            Duration::from_secs(5),
            russh::server::run_stream(config(), server, handler),
        )
        .await
        .unwrap();
        (session, phase, cut)
    }

    fn config() -> Arc<russh::server::Config> {
        Arc::new(russh::server::Config::default())
    }

    /// GHSA-crrq-jm9w-rv67: a client that sends part of an identification line and nothing more is
    /// dropped at the deadline, not after the inactivity timeout, and frees its slot.
    #[tokio::test]
    async fn a_client_that_never_identifies_is_dropped_at_the_deadline_and_frees_its_slot() {
        let gate = UnidentifiedGate::new(1, 1);
        let (server, client) = idle_client(b"SSH-2.0-").await;
        let source = server.peer_addr().unwrap().ip();
        let slot = gate.admit(source).unwrap();
        assert_eq!(gate.available(), 0);
        let started = Instant::now();
        let (handler, _phase) = new_handler(slot);
        let result = identified_within(
            Duration::from_millis(300),
            russh::server::run_stream(config(), server, handler),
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
        let (server, client) = idle_client(b"SSH-2.0-test\r\n").await;
        let source = server.peer_addr().unwrap().ip();
        let slot = gate.admit(source).unwrap();
        let (handler, _phase) = new_handler(slot);
        let result = identified_within(
            Duration::from_secs(5),
            russh::server::run_stream(config(), server, handler),
        )
        .await;
        match result {
            // Identified: the session task now owns the handler, so the slot stays held
            // until the connection ends.
            Ok(_session) => {
                assert_eq!(gate.available(), 0);
                client.abort();
                assert_slot_freed(&gate, source).await;
                return;
            }
            Err(error) => assert!(
                !error.to_string().contains("no SSH identification line"),
                "{error}"
            ),
        }
        assert_eq!(gate.available(), 1);
        client.abort();
    }

    /// Fill the cap with idle clients from one source and from several; once they time
    /// out, every slot is free again and a fresh connection is admitted.
    #[tokio::test]
    async fn a_full_gate_admits_again_once_its_idle_clients_time_out() {
        let gate = UnidentifiedGate::new(4, 2);
        let mut clients = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (server, client) = idle_client(b"S").await;
            clients.push(client);
            let source = server.peer_addr().unwrap().ip();
            // All test clients share 127.0.0.1: the per-source cap of 2 refuses the third.
            let Some(slot) = gate.admit(source) else {
                assert_eq!(gate.held_by(source), 2);
                continue;
            };
            let (handler, _phase) = new_handler(slot);
            tasks.push(tokio::spawn(identified_within(
                Duration::from_millis(300),
                russh::server::run_stream(config(), server, handler),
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

    /// A connection still in key exchange at the pre-auth bound is closed, and its slot is
    /// free for the next connection.
    #[tokio::test]
    async fn a_connection_still_in_key_exchange_at_the_bound_is_closed_and_frees_its_slot() {
        let gate = UnidentifiedGate::new(1, 1);
        let (server, client) = idle_client(b"SSH-2.0-test\r\n").await;
        let source = server.peer_addr().unwrap().ip();
        let (session, phase, cut) = identified_session(&gate, server).await;
        let started = Instant::now();
        let result = run_within_pre_auth(session, deadlines(300, 5000), phase, cut).await;
        let error = result.err().unwrap();
        assert!(error.to_string().contains("authenticate"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_slot_freed(&gate, source).await;
        client.abort();
    }

    /// Bytes arriving slower than a packet completes do not extend the pre-auth bound.
    #[tokio::test]
    async fn a_connection_sending_partial_packets_is_closed_at_the_bound() {
        let gate = UnidentifiedGate::new(1, 1);
        let (server, client) = trickling_client(b"SSH-2.0-test\r\n").await;
        let source = server.peer_addr().unwrap().ip();
        let (session, phase, cut) = identified_session(&gate, server).await;
        let started = Instant::now();
        let result = run_within_pre_auth(session, deadlines(400, 5000), phase, cut).await;
        let error = result.err().unwrap();
        assert!(error.to_string().contains("authenticate"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_slot_freed(&gate, source).await;
        client.abort();
    }

    /// The slot stays held after identification, while the client is in
    /// key exchange: a second connection from the same source is refused at cap 1.
    #[tokio::test]
    async fn the_slot_is_held_after_identification_until_the_connection_ends() {
        let gate = UnidentifiedGate::new(1, 1);
        let (server, client) = idle_client(b"SSH-2.0-test\r\n").await;
        let source = server.peer_addr().unwrap().ip();
        let (session, phase, cut) = identified_session(&gate, server).await;
        let cut_later = cut.clone();
        let task = tokio::spawn(run_within_pre_auth(
            session,
            deadlines(5000, 5000),
            phase,
            cut,
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!task.is_finished());
        assert_eq!(gate.available(), 0);
        assert!(gate.admit(source).is_none(), "the slot must still be held");
        // The connection ending any other way frees it too.
        cut_later.shutdown(Shutdown::Both).unwrap();
        let _ = task.await;
        assert_slot_freed(&gate, source).await;
        client.abort();
    }

    /// Authentication succeeding frees the slot and ends the deadlines, and the phase never
    /// moves back once it is done.
    #[tokio::test]
    async fn the_slot_is_released_when_authentication_succeeds() {
        let gate = UnidentifiedGate::new(1, 1);
        let source = "192.0.2.1".parse().unwrap();
        let (mut handler, mut phase) = new_handler(gate.admit(source).unwrap());
        let signal = handler.pre_auth.as_ref().unwrap().signal();
        assert_eq!(gate.available(), 0);
        assert_eq!(*phase.borrow_and_update(), PreAuthPhase::KeyExchange);
        handler.key_exchange_done();
        assert_eq!(*phase.borrow_and_update(), PreAuthPhase::Authentication);
        assert_eq!(gate.available(), 0);
        handler.leave_pre_auth();
        assert_eq!(*phase.borrow_and_update(), PreAuthPhase::Done);
        assert_eq!(gate.available(), 1);
        assert_eq!(gate.held_by(source), 0);
        signal.web_approval_started();
        assert_eq!(*phase.borrow_and_update(), PreAuthPhase::Done);
    }

    /// The bound runs from identification to authentication: reaching the authentication
    /// phase does not restart it.
    #[tokio::test]
    async fn a_connection_still_authenticating_at_the_bound_is_closed() {
        let gate = UnidentifiedGate::new(1, 1);
        let (handler, phase) = new_handler(gate.admit("192.0.2.1".parse().unwrap()).unwrap());
        let started = Instant::now();
        let task = tokio::spawn(run_within_pre_auth(
            std::future::pending::<Result<(), anyhow::Error>>(),
            deadlines(400, 5000),
            phase,
            unused_socket().await,
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        handler.key_exchange_done();
        let error = task.await.unwrap().err().unwrap();
        assert!(error.to_string().contains("authenticate"), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(350));
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "the bound was restarted"
        );
    }

    /// A web-approval round extends the bound: a client that the anonymous bound would cut
    /// is not cut once the round has begun, and is cut at the extended bound.
    #[tokio::test]
    async fn a_web_approval_round_extends_the_pre_auth_bound() {
        let gate = UnidentifiedGate::new(1, 1);
        let (handler, phase) = new_handler(gate.admit("192.0.2.1".parse().unwrap()).unwrap());
        let signal = handler.pre_auth.as_ref().unwrap().signal();
        let started = Instant::now();
        let task = tokio::spawn(run_within_pre_auth(
            std::future::pending::<Result<(), anyhow::Error>>(),
            deadlines(300, 900),
            phase,
            unused_socket().await,
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        signal.web_approval_started();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!task.is_finished(), "cut at the anonymous bound");
        let error = task.await.unwrap().err().unwrap();
        assert!(error.to_string().contains("authenticate"), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert!(started.elapsed() < Duration::from_millis(2500));
    }

    /// A phase already past key exchange when the deadline starts to follow it gets its
    /// bound at once.
    #[tokio::test]
    async fn a_connection_already_in_web_approval_gets_the_extended_bound() {
        let gate = UnidentifiedGate::new(1, 1);
        let (handler, phase) = new_handler(gate.admit("192.0.2.1".parse().unwrap()).unwrap());
        handler
            .pre_auth
            .as_ref()
            .unwrap()
            .signal()
            .web_approval_started();
        let task = tokio::spawn(run_within_pre_auth(
            std::future::pending::<Result<(), anyhow::Error>>(),
            deadlines(100, 700),
            phase,
            unused_socket().await,
        ));
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(!task.is_finished(), "cut at the anonymous bound");
        assert!(task.await.unwrap().is_err());
    }

    /// Success removes the bound: a session that outlives it still completes.
    #[tokio::test]
    async fn authentication_success_ends_the_pre_auth_bound() {
        let gate = UnidentifiedGate::new(1, 1);
        let (mut handler, phase) = new_handler(gate.admit("192.0.2.1".parse().unwrap()).unwrap());
        let task = tokio::spawn(run_within_pre_auth(
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok::<(), anyhow::Error>(())
            },
            deadlines(100, 200),
            phase,
            unused_socket().await,
        ));
        handler.key_exchange_done();
        handler.leave_pre_auth();
        assert!(task.await.unwrap().is_ok());
        assert_eq!(gate.available(), 1);
    }

    /// At most `MAX_WEB_APPROVAL_PER_SOURCE` connections per source get the web-approval
    /// extension: a third from the same source keeps the pre-auth bound, one that ends frees
    /// its share, and another source is unaffected.
    #[tokio::test]
    async fn the_web_approval_extension_is_limited_per_source() {
        let gate = UnidentifiedGate::new(100, 8);
        let source = "192.0.2.1".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..3 {
            let (handler, phase) = new_handler(gate.admit(source).unwrap());
            handler
                .pre_auth
                .as_ref()
                .unwrap()
                .signal()
                .web_approval_started();
            held.push((handler, phase));
        }
        let phases: Vec<_> = held.iter().map(|(_, phase)| *phase.borrow()).collect();
        assert_eq!(
            phases,
            [
                PreAuthPhase::WebApproval,
                PreAuthPhase::WebApproval,
                PreAuthPhase::KeyExchange,
            ]
        );

        // The third also keeps the bound if it asks again.
        held[2]
            .0
            .pre_auth
            .as_ref()
            .unwrap()
            .signal()
            .web_approval_started();
        assert_eq!(*held[2].1.borrow(), PreAuthPhase::KeyExchange);

        // One holder ending frees its share for a new connection.
        drop(held.remove(0));
        let (handler, phase) = new_handler(gate.admit(source).unwrap());
        handler
            .pre_auth
            .as_ref()
            .unwrap()
            .signal()
            .web_approval_started();
        assert_eq!(*phase.borrow(), PreAuthPhase::WebApproval);

        // Another source is unaffected.
        let (other, other_phase) = new_handler(gate.admit("192.0.2.2".parse().unwrap()).unwrap());
        other
            .pre_auth
            .as_ref()
            .unwrap()
            .signal()
            .web_approval_started();
        assert_eq!(*other_phase.borrow(), PreAuthPhase::WebApproval);
    }

    /// Two connected TCP streams: (server end, client end).
    async fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    struct AcceptingClient;

    impl russh::client::Handler for AcceptingClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// A real russh client against the real `ServerHandler`: the phase moves past key
    /// exchange on its first authentication request (a `none` request here), the slot is
    /// held while it is rejected, and it is freed when a password is accepted, while the
    /// connection is still open. Fails if `authentication_banner` stops calling
    /// `key_exchange_done`, or `auth_succeeded` stops calling `leave_pre_auth`. The session
    /// side of the handler's events is a task that accepts every password.
    #[tokio::test]
    async fn a_real_client_moves_the_phase_past_key_exchange_and_login_frees_the_slot() {
        use russh::keys::{Algorithm, PrivateKey};
        use warpgate_common::helpers::rng::get_crypto_rng;

        let gate = UnidentifiedGate::new(1, 1);
        let (server, client_stream) = connected_pair().await;
        let source = server.peer_addr().unwrap().ip();
        let cut = Arc::new(std::net::TcpStream::from(
            server.as_fd().try_clone_to_owned().unwrap(),
        ));
        let (handler, phase, mut events) = new_handler_with_events(gate.admit(source).unwrap());
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                if let ServerHandlerEvent::AuthPassword(_, _, reply) = event {
                    let _ = reply.send(russh::server::Auth::Accept);
                }
            }
        });
        let mut probe = phase.clone();

        let mut server_config = russh::server::Config::default();
        server_config.keys =
            vec![PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()];
        server_config.auth_rejection_time = Duration::from_millis(1);
        server_config.auth_rejection_time_initial = Some(Duration::ZERO);
        let server_config = Arc::new(server_config);
        let server_task = tokio::spawn(async move {
            let session = identified_within(
                Duration::from_secs(5),
                russh::server::run_stream(server_config, server, handler),
            )
            .await?;
            run_within_pre_auth(session, deadlines(10_000, 10_000), phase, cut).await
        });

        let mut client = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_stream,
            AcceptingClient,
        )
        .await
        .unwrap();
        assert_eq!(*probe.borrow_and_update(), PreAuthPhase::KeyExchange);
        assert_eq!(gate.available(), 0);

        let result = client.authenticate_none("user").await.unwrap();
        assert!(!result.success());
        assert_eq!(*probe.borrow_and_update(), PreAuthPhase::Authentication);
        assert_eq!(gate.available(), 0, "the slot is held while authenticating");

        let result = client.authenticate_password("user", "pw").await.unwrap();
        assert!(result.success());
        tokio::time::timeout(
            Duration::from_secs(5),
            probe.wait_for(|phase| *phase == PreAuthPhase::Done),
        )
        .await
        .expect("the phase never reached Done")
        .unwrap();
        assert!(!server_task.is_finished(), "the connection is still open");
        assert_slot_freed(&gate, source).await;

        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    }

    /// A write parked on a peer that never reads must fail once the duplicate
    /// descriptor is shut down; that wake-up is what ends an idle client.
    #[test]
    fn the_server_offers_no_finite_field_diffie_hellman_kex() {
        let kex = super::server_preferred().kex;
        let offered: Vec<&str> = kex.iter().map(|name| name.as_ref()).collect();
        assert!(
            offered
                .iter()
                .all(|name| !name.starts_with("diffie-hellman")),
            "{offered:?}"
        );
        for expected in [
            russh::kex::CURVE25519,
            russh::kex::MLKEM768X25519_SHA256,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ] {
            assert!(kex.contains(&expected), "{expected:?} missing: {offered:?}");
        }
    }

    struct BareServer;

    impl russh::server::Handler for BareServer {
        type Error = russh::Error;
    }

    /// Runs a russh client offering only `kex` against a russh server using the
    /// server's real `Preferred`; true when the client gets as far as an answered
    /// `none` authentication request.
    async fn client_with_only_kex_connects(kex: russh::kex::Name) -> bool {
        client_with_only_kex(kex).await.0
    }

    /// As `client_with_only_kex_connects`, plus the server session's error when it
    /// ended with one within a second of the client finishing.
    async fn client_with_only_kex(kex: russh::kex::Name) -> (bool, Option<String>) {
        use russh::keys::{Algorithm, PrivateKey};
        use warpgate_common::helpers::rng::get_crypto_rng;

        let (server, client_stream) = connected_pair().await;
        let mut server_config = russh::server::Config::default();
        server_config.keys =
            vec![PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap()];
        server_config.preferred = super::server_preferred();
        server_config.auth_rejection_time = Duration::from_millis(1);
        server_config.auth_rejection_time_initial = Some(Duration::ZERO);
        let server_config = Arc::new(server_config);
        let server_task = tokio::spawn(async move {
            russh::server::run_stream(server_config, server, BareServer)
                .await?
                .await
        });
        let mut client_config = russh::client::Config::default();
        client_config.preferred = russh::Preferred {
            kex: std::borrow::Cow::Owned(vec![kex]),
            ..Default::default()
        };
        let connected = tokio::time::timeout(Duration::from_secs(10), async move {
            let mut client = russh::client::connect_stream(
                Arc::new(client_config),
                client_stream,
                AcceptingClient,
            )
            .await
            .ok()?;
            client.authenticate_none("user").await.ok()
        })
        .await
        .expect("the handshake neither finished nor failed");
        let server_error = match tokio::time::timeout(Duration::from_secs(1), server_task).await {
            Ok(Ok(Err(error))) => Some(error.to_string()),
            _ => None,
        };
        (connected.is_some(), server_error)
    }

    /// The server's session ends with russh's `NoCommonAlgo` error; in Warpgate,
    /// `_run_stream` logs it at error level as "Session failed".
    #[tokio::test]
    async fn a_client_offering_only_diffie_hellman_group14_is_refused() {
        for kex in [russh::kex::DH_G14_SHA256, russh::kex::DH_GEX_SHA256] {
            let (connected, server_error) = client_with_only_kex(kex).await;
            assert!(!connected, "{kex:?}");
            let server_error = server_error.unwrap_or_default();
            println!("server error for {kex:?}: {server_error}");
            assert!(
                server_error.starts_with("No common Kex algorithm"),
                "{server_error}"
            );
        }
    }

    #[tokio::test]
    async fn clients_offering_only_curve25519_mlkem_or_ecdh_connect() {
        for kex in [
            russh::kex::MLKEM768X25519_SHA256,
            russh::kex::CURVE25519,
            russh::kex::ECDH_SHA2_NISTP256,
        ] {
            assert!(client_with_only_kex_connects(kex).await, "{kex:?}");
        }
    }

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
