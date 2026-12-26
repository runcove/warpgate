use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use futures::stream::iter;
use futures::{Stream, StreamExt};
use poem::listener::{AcceptorExt, BoxAcceptor, TcpAcceptor};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::wrappers::TcpListenerStream;
use tracing::warn;

use crate::WarpgateError;

/// One or more socket addresses served as one listener. Never empty: `first`
/// plus `more`. Every address gets its own socket and all of them feed the
/// same acceptor, so whatever wraps that acceptor (e.g. the loopback owner
/// check) applies to each of them.
#[derive(Clone, PartialEq, Eq)]
pub struct ListenEndpoint {
    first: SocketAddr,
    more: Vec<SocketAddr>,
}

impl JsonSchema for ListenEndpoint {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ListenEndpoint".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string" })
    }
}

/// The schema of a field read with [`ListenEndpoint::deserialize_one_or_many`].
#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
pub enum ListenEndpointOrList {
    One(ListenEndpoint),
    Many(Vec<ListenEndpoint>),
}

/// IPv6 sockets are v6-only, so `[::]` and `0.0.0.0` can be bound side by
/// side on one port regardless of the `bindv6only` sysctl.
fn bind_socket(addr: SocketAddr) -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    // Lets a restarted listener rebind while connections it accepted linger in
    // TIME_WAIT. On Windows, SO_REUSEADDR would instead allow taking over a
    // port another socket is actively listening on, so std and mio skip it there.
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

fn listen_on(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let socket = bind_socket(addr)?;
    socket.listen(1024)?;
    Ok(socket.into())
}

impl ListenEndpoint {
    /// The first address; the only one for an endpoint written as a single
    /// address.
    pub const fn address(&self) -> SocketAddr {
        self.first
    }

    /// Every address, the first one first.
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        std::iter::once(self.first).chain(self.more.iter().copied())
    }

    /// An endpoint on every one of `addresses`; `None` for an empty list.
    pub fn from_addresses(addresses: impl IntoIterator<Item = SocketAddr>) -> Option<Self> {
        let mut addresses = addresses.into_iter();
        Some(Self {
            first: addresses.next()?,
            more: addresses.collect(),
        })
    }

    /// `[::]` means every interface of both families, and the IPv6 socket is
    /// v6-only (see [`bind_socket`]), so IPv4 needs a listener of its own.
    fn addresses_to_listen_on(&self) -> Vec<SocketAddr> {
        self.addresses()
            .flat_map(|addr| {
                if addr.ip() == Ipv6Addr::UNSPECIFIED {
                    vec![
                        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), addr.port()),
                        addr,
                    ]
                } else {
                    vec![addr]
                }
            })
            .collect()
    }

    /// Binds every address without listening, so nothing can connect before
    /// the real listener is up (e.g. a `wait_port()` poll racing startup).
    pub fn probe(&self) -> Result<(), WarpgateError> {
        let _bound = self
            .addresses_to_listen_on()
            .into_iter()
            .map(bind_socket)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(())
    }

    // async so that `from_std` only runs inside the runtime it registers with
    // (it panics anywhere else)
    #[allow(clippy::unused_async)]
    pub async fn tcp_listeners(&self) -> Result<Vec<TcpListener>, WarpgateError> {
        Ok(self
            .addresses_to_listen_on()
            .into_iter()
            .map(|addr| TcpListener::from_std(listen_on(addr)?))
            .collect::<std::io::Result<_>>()?)
    }

    pub async fn poem_acceptor(&self) -> Result<BoxAcceptor, WarpgateError> {
        self.tcp_listeners()
            .await?
            .into_iter()
            .map(|listener| TcpAcceptor::from_tokio(listener).map(AcceptorExt::boxed))
            .reduce(|a, b| Ok(a?.combine(b?).boxed()))
            .ok_or_else(|| WarpgateError::InconsistentState("no address to listen on".into()))?
            .map_err(Into::into)
    }

    pub async fn tcp_accept_stream(
        &self,
    ) -> Result<impl Stream<Item = TcpStream> + Unpin + Send + 'static, WarpgateError> {
        Ok(iter(
            self.tcp_listeners()
                .await?
                .into_iter()
                .map(TcpListenerStream::new),
        )
        .flatten_unordered(None)
        .filter_map(|result| async {
            match result {
                Ok(stream) => Some(stream),
                Err(error) => {
                    // #1962 - accept errors as transient (e.g. EMFILE)
                    // and don't kill the listener
                    warn!(%error, "Failed to accept connection");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    None
                }
            }
        })
        .boxed())
    }

    /// The first address's port.
    pub const fn port(&self) -> u16 {
        self.first.port()
    }

    /// Whether every address this endpoint listens on is a loopback one:
    /// 127.0.0.0/8, `::1`, or 127.0.0.0/8 in IPv4-mapped form
    /// (`::ffff:127.0.0.1`). A wildcard (`0.0.0.0`, `[::]`) is not: it also
    /// listens on every other interface. One address that is not loopback
    /// makes the whole endpoint not loopback.
    pub fn is_loopback(&self) -> bool {
        self.addresses().all(|addr| is_loopback_ip(addr.ip()))
    }

    /// Whether every address has the same port.
    pub fn has_one_port(&self) -> bool {
        self.more
            .iter()
            .all(|addr| addr.port() == self.first.port())
    }

    /// Reads either one address (as a string) or a non-empty list of them.
    /// For config fields that accept several addresses; every other
    /// `ListenEndpoint` field takes exactly one.
    pub fn deserialize_one_or_many<'de, D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(String),
            Many(Vec<String>),
        }
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(v) => Ok(Self::from(resolve(&v)?)),
            OneOrMany::Many(list) => {
                let addresses = list
                    .iter()
                    .map(|v| resolve(v))
                    .collect::<Result<Vec<SocketAddr>, _>>()?;
                for (i, addr) in addresses.iter().enumerate() {
                    if addresses.iter().skip(i + 1).any(|other| other == addr) {
                        return Err(serde::de::Error::custom(format!(
                            "listen address {addr} appears more than once"
                        )));
                    }
                }
                Self::from_addresses(addresses)
                    .ok_or_else(|| serde::de::Error::custom("the listen list is empty"))
            }
        }
    }
}

/// Whether an address is a loopback one: 127.0.0.0/8, `::1`, or 127.0.0.0/8
/// in IPv4-mapped form (`::ffff:127.0.0.1`).
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback())
        }
    }
}

impl From<SocketAddr> for ListenEndpoint {
    fn from(addr: SocketAddr) -> Self {
        Self {
            first: addr,
            more: Vec::new(),
        }
    }
}

fn resolve<E: serde::de::Error>(v: &str) -> Result<SocketAddr, E> {
    v.to_socket_addrs()
        .map_err(|e| E::custom(format!("failed to resolve {v} into a TCP endpoint: {e:?}")))?
        .next()
        .ok_or_else(|| E::custom(format!("failed to resolve {v} into a TCP endpoint")))
}

impl<'de> Deserialize<'de> for ListenEndpoint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let v: String = Deserialize::deserialize::<D>(deserializer)?;
        Ok(Self::from(resolve(&v)?))
    }
}

impl Serialize for ListenEndpoint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.more.is_empty() {
            self.first.serialize(serializer)
        } else {
            serializer.collect_seq(self.addresses())
        }
    }
}

impl Debug for ListenEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.more.is_empty() {
            self.first.fmt(f)
        } else {
            f.debug_list().entries(self.addresses()).finish()
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn rebinds_while_accepted_connections_are_in_time_wait() {
        let endpoint = ListenEndpoint::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        let listener = endpoint.tcp_listeners().await.unwrap().pop().unwrap();
        let addr = listener.local_addr().unwrap();

        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        // The side that closes first is the one left in TIME_WAIT.
        drop(server);
        client.read_to_end(&mut Vec::new()).await.unwrap();
        drop(client);
        drop(listener);

        // Windows allows a plain bind during TIME_WAIT
        #[cfg(not(windows))]
        {
            let plain = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            assert!(
                plain.bind(&addr.into()).is_err(),
                "port should be held by TIME_WAIT without SO_REUSEADDR"
            );
        }

        let endpoint = ListenEndpoint::from(addr);
        endpoint.probe().unwrap();
        endpoint.tcp_listeners().await.unwrap();
    }

    #[tokio::test]
    async fn unspecified_v6_listens_on_both_families() {
        let port = std::net::TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let endpoint = ListenEndpoint::from(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)));
        endpoint.probe().unwrap();
        let listeners = endpoint.tcp_listeners().await.unwrap();

        let families: Vec<_> = listeners
            .iter()
            .map(|l| l.local_addr().unwrap().is_ipv4())
            .collect();
        assert_eq!(families, [true, false]);

        for listener in listeners {
            let loopback: std::net::IpAddr = if listener.local_addr().unwrap().is_ipv4() {
                Ipv4Addr::LOCALHOST.into()
            } else {
                Ipv6Addr::LOCALHOST.into()
            };
            let client = TcpStream::connect((loopback, port)).await.unwrap();
            let (_, peer) = listener.accept().await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
        }
    }

    fn endpoint(address: &str) -> ListenEndpoint {
        ListenEndpoint::from(address.parse::<SocketAddr>().unwrap())
    }

    #[test]
    fn unit_loopback_addresses_are_loopback() {
        for address in [
            "127.0.0.1:8888",
            "127.1.2.3:8888",
            "[::1]:8888",
            "[::ffff:127.0.0.1]:8888",
        ] {
            assert!(endpoint(address).is_loopback(), "{address}");
        }
    }

    #[test]
    fn unit_wildcard_and_other_addresses_are_not_loopback() {
        for address in [
            "0.0.0.0:8888",
            "[::]:8888",
            "203.0.113.10:8888",
            "198.51.100.7:8888",
            "[2001:db8::1]:8888",
            "[::ffff:203.0.113.10]:8888",
            "[::ffff:0.0.0.0]:8888",
        ] {
            assert!(!endpoint(address).is_loopback(), "{address}");
        }
    }

    #[test]
    fn unit_several_addresses_are_loopback_only_when_all_are() {
        let many = |addresses: &[&str]| {
            ListenEndpoint::from_addresses(addresses.iter().map(|a| a.parse().unwrap())).unwrap()
        };
        assert!(many(&["127.0.0.1:8888", "[::1]:8888"]).is_loopback());
        assert!(!many(&["127.0.0.1:8888", "203.0.113.10:8888"]).is_loopback());
        assert!(!many(&["[::1]:8888", "0.0.0.0:8888"]).is_loopback());
        assert!(ListenEndpoint::from_addresses([]).is_none());
    }

    #[tokio::test]
    async fn several_addresses_each_get_a_listener() {
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let endpoint = ListenEndpoint::from_addresses([
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ])
        .unwrap();
        endpoint.probe().unwrap();
        let listeners = endpoint.tcp_listeners().await.unwrap();
        assert_eq!(listeners.len(), 2);
    }
}
