mod channel_registry;
mod channel_writer;
mod event_intake;
mod exec_recording;
mod russh_handler;
mod service_output;
mod session;
mod session_handle;
pub mod target_menu;
#[cfg(test)]
mod window_flow_tests;
use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
pub(crate) use channel_writer::OUTBOUND_DATA_SLOTS;
use futures::FutureExt;
use futures::future::BoxFuture;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::{MethodKind, MethodSet, Preferred, kex};
#[cfg(test)]
pub(crate) use russh_handler::MAX_QUEUED_MESSAGES;
pub(crate) use russh_handler::{
    CHANNEL_INPUT_COST, CHANNEL_WINDOW, CONNECTION_REQUEST_LIMIT, CONNECTION_WINDOW_POOL,
    INITIAL_WINDOW, MAX_CHANNELS_PER_CONNECTION, QUEUED_MESSAGE_COST,
};
pub use russh_handler::{ChannelInputs, ServerHandler};
pub(crate) use session::EVENT_QUEUE_CAPACITY as SESSION_EVENT_QUEUE;
pub use session::ServerSession;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::task::AbortOnDropHandle;
use tracing::*;
use warpgate_common::helpers::net::{FirstSpeaker, PreAuth, accept_loop};
use warpgate_common::{ListenEndpoint, Protocol};
use warpgate_core::{Services, State, UserSessionStateInit};
use warpgate_db_entities::Parameters;

use crate::keys::load_host_keys;
use crate::post_quantum_only_algorithms;
use crate::server::session_handle::SSHSessionHandle;

const CLASSICAL_HOST_KEY_ALGORITHMS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::Rsa { hash: None },
];

/// The host key algorithms offered to clients. The server holds a
/// post-quantum host key either way; leaving its algorithm out keeps russh
/// from serving it.
fn host_key_algorithms(post_quantum: bool) -> Cow<'static, [Algorithm]> {
    if post_quantum {
        std::iter::once(Algorithm::MlDsa44Ed25519)
            .chain(CLASSICAL_HOST_KEY_ALGORITHMS.iter().cloned())
            .collect()
    } else {
        Cow::Borrowed(CLASSICAL_HOST_KEY_ALGORITHMS)
    }
}

/// Key exchanges offered to clients. The finite-field Diffie-Hellman groups and
/// group exchange, which russh offers by default, are left out: they cost far
/// more CPU per handshake, before the client has authenticated.
const CLIENT_KEX_ORDER: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

fn algorithms_for_clients(post_quantum_only: bool) -> Preferred {
    if post_quantum_only {
        post_quantum_only_algorithms()
    } else {
        Preferred {
            kex: Cow::Borrowed(CLIENT_KEX_ORDER),
            ..Preferred::DEFAULT
        }
    }
}

/// Most channels open at once on one client connection. russh sizes its re-key
/// buffer limit from the windows of all open channels, so this bounds that too.
const MAX_CHANNELS: u32 = 256;

/// How many messages to the client russh queues before it takes them.
pub(crate) const RUSSH_EVENT_BUFFER: usize = 100;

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

    Ok(async move {
        accept_loop(
            "SSH connection",
            listener,
            proxy_protocol,
            FirstSpeaker::Client,
            services.login_protection.clone(),
            move |stream, remote_address, pre_auth| {
                let russh_config_init = russh_config_init.clone();
                let services = services.clone();
                async move {
                    handle_connection(
                        services,
                        russh_config_init,
                        stream,
                        remote_address,
                        pre_auth,
                    )
                    .await
                }
            },
        )
        .await;
        Ok(())
    }
    .boxed())
}

async fn handle_connection(
    services: Services,
    russh_config_init: Arc<RusshConfigInit>,
    stream: TcpStream,
    remote_address: SocketAddr,
    pre_auth: PreAuth,
) -> Result<()> {
    let (session_handle, session_handle_rx) = SSHSessionHandle::new();

    let (server_handle, wrapped_stream) = State::register_user_session_with_stream(
        &services.state,
        crate::PROTOCOL_NAME,
        UserSessionStateInit {
            remote_address: Some(remote_address),
            handle: Box::new(session_handle),
        },
        stream,
        pre_auth.clone(),
    )
    .await
    .context("registering session")?;

    let id = server_handle.lock().await.user_session_id();

    let (event_tx, event_rx) = unbounded_channel();

    let parameters = Parameters::Entity::get(&services.db).await?;
    // Normalize line endings for terminal display.
    let banner = parameters
        .banner_text()
        .map(|text| format!("{}\r\n", text.replace("\r\n", "\n").replace('\n', "\r\n")));

    let channel_inputs = ChannelInputs::default();
    let handler = ServerHandler::new(event_tx, banner, channel_inputs.clone());

    let russh_config = {
        let config = services.config.lock().await;

        // `Config` is `#[non_exhaustive]`, so fields are set on the default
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
        russh_config.event_buffer_size = RUSSH_EVENT_BUFFER;
        russh_config.max_channels = MAX_CHANNELS as usize;
        russh_config.nodelay = true;
        // Each channel's window is given back only once the target side
        // has taken its input (see `russh_handler::INITIAL_WINDOW`), so
        // the client is held back per channel and the connection's reader
        // never stops.
        russh_config.window_size = russh_handler::INITIAL_WINDOW;
        russh_config.window_adjust_on_receipt = false;
        russh_config.preferred = Preferred {
            key: host_key_algorithms(parameters.ssh_post_quantum_host_key_enabled),
            ..algorithms_for_clients(
                services
                    .post_quantum_policy()
                    .await?
                    .clients
                    .contains(Protocol::Ssh),
            )
        };
        russh_config
    };

    let russh_config = Arc::new(russh_config);

    // The protocol task owns the client socket. The session ends the
    // connection by dropping this handle
    let protocol_task = AbortOnDropHandle::new(
        tokio::task::Builder::new()
            .name(&format!("SSH {id} protocol"))
            .spawn(_run_stream(russh_config, wrapped_stream, handler))?,
    );

    let session = match ServerSession::start(
        remote_address,
        &services,
        server_handle,
        session_handle_rx,
        event_rx,
        channel_inputs,
        protocol_task,
        pre_auth,
    )
    .await
    {
        Ok(session) => session,
        Err(error) => {
            error!(%error, "Error setting up session");
            return Err(error);
        }
    };

    // The listener drops this future to close a connection that didn't
    // authenticate in time. That aborts the session task, which drops the
    // protocol task's handle
    let session = AbortOnDropHandle::new(
        tokio::task::Builder::new()
            .name(&format!("SSH {id} session"))
            .spawn(session)?,
    );
    let _ = session.await;

    Ok(())
}

async fn _run_stream<R>(
    config: Arc<russh::server::Config>,
    socket: R,
    handler: ServerHandler,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ret = async move {
        let (_, session) = russh::server::start_stream(config, socket, handler).await?;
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
    use std::borrow::Cow;
    use std::sync::{Arc, Mutex};

    use russh::Preferred;
    use russh::keys::{Algorithm, PublicKeyOrCertificate, decode_secret_key};
    use warpgate_common::SshHostKeyKind;

    use super::{algorithms_for_clients, host_key_algorithms};

    struct NoAuthServer;

    impl russh::server::Handler for NoAuthServer {
        type Error = russh::Error;
    }

    struct RecordingClient(Arc<Mutex<Option<Algorithm>>>);

    impl russh::client::Handler for RecordingClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            server_public_key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            *self.0.lock().unwrap() = Some(server_public_key.public_key().algorithm());
            Ok(true)
        }
    }

    /// The host key algorithm that a client ends up with, or the error that
    /// ended its handshake
    async fn handshake(server: Preferred, client: Preferred) -> Result<Algorithm, russh::Error> {
        let keys = [SshHostKeyKind::Ed25519, SshHostKeyKind::MlDsa44Ed25519]
            .map(|kind| decode_secret_key(&kind.generate_openssh().unwrap(), None).unwrap());
        let mut server_config = russh::server::Config::default();
        server_config.keys = keys.into();
        server_config.preferred = server;
        let server = Arc::new(server_config);
        let mut client_config = russh::client::Config::default();
        client_config.preferred = client;
        let client = Arc::new(client_config);

        let (client_stream, server_stream) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            if let Ok(session) =
                russh::server::run_stream(server, server_stream, NoAuthServer).await
            {
                let _ = session.await;
            }
        });
        let seen = Arc::new(Mutex::new(None));
        russh::client::connect_stream(client, client_stream, RecordingClient(seen.clone())).await?;
        let algorithm = seen.lock().unwrap().take();
        Ok(algorithm.unwrap())
    }

    async fn negotiated_host_key(
        post_quantum_enabled: bool,
        client_asks_for: &'static [Algorithm],
    ) -> Algorithm {
        handshake(
            Preferred {
                key: host_key_algorithms(post_quantum_enabled),
                ..<_>::default()
            },
            Preferred {
                key: Cow::Borrowed(client_asks_for),
                ..<_>::default()
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_client_without_a_post_quantum_key_exchange_is_refused_when_required() {
        let server = algorithms_for_clients;
        let classical_client = || Preferred {
            kex: Cow::Borrowed(&[russh::kex::CURVE25519]),
            ..<_>::default()
        };
        let aes_128_client = || Preferred {
            cipher: Cow::Borrowed(&[russh::cipher::AES_128_CTR]),
            ..<_>::default()
        };

        assert!(handshake(server(false), classical_client()).await.is_ok());
        assert!(handshake(server(true), classical_client()).await.is_err());
        assert!(handshake(server(true), aes_128_client()).await.is_err());
        assert!(handshake(server(true), Preferred::default()).await.is_ok());
    }

    #[test]
    fn no_finite_field_diffie_hellman_is_offered() {
        for post_quantum_only in [false, true] {
            let kex = algorithms_for_clients(post_quantum_only).kex;
            assert!(
                kex.iter()
                    .all(|name| !name.as_ref().starts_with("diffie-hellman")),
                "{kex:?}"
            );
            assert!(kex.contains(&russh::kex::MLKEM768X25519_SHA256));
            assert!(kex.contains(&russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER));
        }
    }

    #[tokio::test]
    async fn only_elliptic_curve_and_hybrid_key_exchanges_connect() {
        let client = |name| Preferred {
            kex: Cow::Owned(vec![name]),
            ..<_>::default()
        };
        for name in [
            russh::kex::MLKEM768X25519_SHA256,
            russh::kex::SNTRUP761X25519_SHA512,
            russh::kex::CURVE25519,
            russh::kex::ECDH_SHA2_NISTP256,
        ] {
            let result = handshake(algorithms_for_clients(false), client(name)).await;
            assert!(result.is_ok(), "{name:?}: {result:?}");
        }
        for name in [russh::kex::DH_G14_SHA256, russh::kex::DH_GEX_SHA256] {
            let result = handshake(algorithms_for_clients(false), client(name)).await;
            assert!(
                matches!(result, Err(russh::Error::NoCommonAlgo { .. })),
                "{name:?}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_post_quantum_host_key_is_served_only_when_enabled_and_preferred() {
        const POST_QUANTUM_FIRST: &[Algorithm] = &[Algorithm::MlDsa44Ed25519, Algorithm::Ed25519];
        const CLASSICAL_FIRST: &[Algorithm] = &[Algorithm::Ed25519, Algorithm::MlDsa44Ed25519];

        assert_eq!(
            negotiated_host_key(true, POST_QUANTUM_FIRST).await,
            Algorithm::MlDsa44Ed25519
        );
        assert_eq!(
            negotiated_host_key(true, CLASSICAL_FIRST).await,
            Algorithm::Ed25519
        );
        assert_eq!(
            negotiated_host_key(false, POST_QUANTUM_FIRST).await,
            Algorithm::Ed25519
        );
    }
}
