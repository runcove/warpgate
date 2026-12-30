use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use futures::{Stream, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::time::{Instant, timeout};
use tracing::{debug, error, info, warn};

use super::proxy_protocol::remote_address;
use crate::WarpgateError;

/// A connection that sends nothing for this long after accept() or PROXY header
/// is assumed to be a port knock / LB test
const KNOCK_TIMEOUT: Duration = Duration::from_millis(1000);

/// How long a server-first protocol waits for a knock to close: a client of
/// such a protocol sends nothing until it has the greeting, so every
/// connection pays this wait in full. A health check that connects and closes
/// at once has its FIN in by now on a local network.
const SERVER_FIRST_KNOCK_TIMEOUT: Duration = Duration::from_millis(10);

/// At most one log line per this long for each reason a listener turns
/// connections away, carrying the count since the last line.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// How many connections of one source may hold the longer deadline of a login
/// that waits for a web approval, per listener. A username can be enough to
/// start such a wait. In all, at most a quarter of the listener's slots hold it
const MAX_APPROVAL_WAITS_PER_SOURCE: usize = 2;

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

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PreAuthLimits {
    /// Per-listener cap. At the cap, a new connection closes the oldest one of
    /// the source that holds the most slots. This keeps idle sockets from
    /// exhausting descriptors
    pub slots: usize,
    /// The number of `slots` that one IPv4 address or IPv6 /56 may occupy
    pub slots_per_source: usize,
    /// The longest time that a connection may stay unauthenticated
    pub timeout: Duration,
}

/// A number of connections per source on one listener: the unauthenticated
/// ones, or those that hold the longer deadline of an approval wait
#[derive(Default)]
struct SourceSlots(Mutex<HashMap<IpAddr, usize>>);

/// A slot that one connection holds for its source
struct SourceSlot {
    sources: Arc<SourceSlots>,
    source: IpAddr,
}

impl SourceSlots {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<SourceSlot> {
        self.try_acquire_within(ip, max, usize::MAX)
    }

    /// Takes a slot unless the source holds `max` or all sources together hold
    /// `max_total`
    fn try_acquire_within(
        self: &Arc<Self>,
        ip: IpAddr,
        max: usize,
        max_total: usize,
    ) -> Option<SourceSlot> {
        let source = source_of(ip);
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.values().sum::<usize>() >= max_total {
            return None;
        }
        let count = counts.entry(source).or_default();
        if *count >= max {
            return None;
        }
        *count += 1;
        Some(SourceSlot {
            sources: self.clone(),
            source,
        })
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut counts = self
            .sources
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.source);
            }
        }
    }
}

/// A listener's unauthenticated connections
#[derive(Default)]
struct Unauthenticated(Mutex<UnauthenticatedConnections>);

#[derive(Default)]
struct UnauthenticatedConnections {
    next_id: u64,
    /// By age, oldest first, with the connection's source. Sending closes the
    /// connection
    evictions: BTreeMap<u64, (IpAddr, oneshot::Sender<()>)>,
}

impl UnauthenticatedConnections {
    /// The oldest connection of the source that holds the most slots, so that
    /// a source that floods the listener closes its own connections. Between
    /// sources with equal counts, the one with the oldest connection
    fn eviction_candidate(&self) -> Option<u64> {
        // ponytail: scans every slot under the lock, but only when the listener
        // is full. Keep per-source counts if the cap grows large
        let mut sources: HashMap<IpAddr, (usize, u64)> = HashMap::new();
        for (id, (source, _)) in &self.evictions {
            sources.entry(*source).or_insert((0, *id)).0 += 1;
        }
        sources
            .into_values()
            .max_by_key(|(count, oldest)| (*count, Reverse(*oldest)))
            .map(|(_, oldest)| oldest)
    }
}

/// A slot that one connection holds on its listener
struct UnauthenticatedSlot {
    connections: Arc<Unauthenticated>,
    id: u64,
}

impl Unauthenticated {
    /// Takes a slot for a connection from `source`. If `max` are taken, the
    /// [eviction candidate](UnauthenticatedConnections::eviction_candidate) is
    /// closed. The receiver resolves when a newer connection closes this one
    fn enter(
        self: &Arc<Self>,
        source: IpAddr,
        max: usize,
    ) -> (UnauthenticatedSlot, oneshot::Receiver<()>) {
        let (evict, evicted) = oneshot::channel();
        let mut connections = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if connections.evictions.len() >= max
            && let Some(candidate) = connections.eviction_candidate()
            && let Some((_, evict)) = connections.evictions.remove(&candidate)
        {
            let _ = evict.send(());
        }
        let id = connections.next_id;
        connections.next_id += 1;
        connections.evictions.insert(id, (source, evict));
        let slot = UnauthenticatedSlot {
            connections: self.clone(),
            id,
        };
        (slot, evicted)
    }
}

impl Drop for UnauthenticatedSlot {
    fn drop(&mut self) {
        self.connections
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evictions
            .remove(&self.id);
    }
}

/// Bounds the log lines for connections turned away for one reason, so a
/// client that keeps connecting cannot fill the log
#[derive(Default)]
struct RefusalLog {
    since_last: AtomicU64,
    last: Mutex<Option<Instant>>,
}

impl RefusalLog {
    /// Counts a refusal. Returns the number since the last line when it is time
    /// to log one, at most once per [`REFUSAL_LOG_INTERVAL`]
    fn note(&self) -> Option<u64> {
        self.since_last.fetch_add(1, Ordering::Relaxed);
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if last.is_some_and(|at| now.duration_since(at) < REFUSAL_LOG_INTERVAL) {
            return None;
        }
        *last = Some(now);
        Some(self.since_last.swap(0, Ordering::Relaxed))
    }
}

/// A listener's [`RefusalLog`]s, one per reason, so that one reason does not
/// hide another
#[derive(Default)]
struct RefusalLogs {
    limits_unreadable: RefusalLog,
    source_full: RefusalLog,
    block_check_failed: RefusalLog,
    evicted: RefusalLog,
    approval_wait: RefusalLog,
}

/// An IPv6 /56 counts as one source. A site usually gets a /56, which
/// contains 256 /64s
fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & (u128::MAX << 72))),
        ip @ IpAddr::V4(_) => ip,
    }
}

/// `configured` connections that have not signed in, or a quarter of the
/// open-files limit if that is fewer: past that they could take the
/// descriptors that signed-in sessions, their targets and the database need.
/// Never zero, which would refuse every connection.
pub fn pre_auth_slots(configured: usize) -> usize {
    #[cfg(unix)]
    if let Ok((soft, _)) =
        nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)
    {
        return slots_within_open_files(configured, soft);
    }
    configured
}

#[cfg(any(unix, test))]
fn slots_within_open_files(configured: usize, open_files: u64) -> usize {
    let share = usize::try_from(open_files / 4).unwrap_or(usize::MAX);
    configured.min(share).max(1)
}

/// Raises the soft open-files limit to the hard limit. Each connection holds a
/// descriptor. The default soft limit under systemd is 1024
#[cfg(unix)]
pub fn raise_open_files_limit() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) else {
        return;
    };
    // macOS rejects a soft limit above OPEN_MAX
    let target = if cfg!(target_os = "macos") {
        hard.min(10240)
    } else {
        // Child processes inherit the limit. Some of them loop over every
        // descriptor number
        hard.min(1 << 20)
    };
    if target > soft {
        match setrlimit(Resource::RLIMIT_NOFILE, target, hard) {
            Ok(()) => debug!(soft, target, "Raised the open files limit"),
            Err(error) => warn!(%error, soft, "Could not raise the open files limit"),
        }
    }
}

/// Limit for concurrent connection setup tasks
pub fn connection_setup_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(4096))
}

/// A connection's unauthenticated phase. The connection holds one of the
/// listener's slots until [`PreAuth::login_finished`]. The listener
/// closes a connection that is still unauthenticated at the deadline, or
/// earlier if the slots run out and it is the one chosen to make room.
///
/// One valid factor does not end the phase: a login that still needs another
/// one, or an approval, counts as unauthenticated.
///
/// The handler passes it to the session registry. The registry ends the phase
/// when the session gets its user
#[derive(Clone)]
pub struct PreAuth {
    /// `None` once the login is finished
    deadline: Arc<watch::Sender<Option<Instant>>>,
    evicted: Arc<AtomicBool>,
    approval_wait: Arc<ApprovalWait>,
}

/// One connection's claim to the longer deadline of an approval wait
struct ApprovalWait {
    /// The connections of the listener that hold the longer deadline
    listener: Arc<SourceSlots>,
    source: IpAddr,
    /// How many connections of the listener may hold it
    max_total: usize,
    refusals: Arc<RefusalLogs>,
    state: Mutex<ApprovalWaitState>,
}

enum ApprovalWaitState {
    NotAsked,
    /// Decided, once per connection. `None` if refused
    Decided(#[allow(dead_code, reason = "held for its Drop")] Option<SourceSlot>),
    /// The login is finished or the connection is closed
    Over,
}

impl ApprovalWait {
    fn new(
        listener: Arc<SourceSlots>,
        source: IpAddr,
        slots: usize,
        refusals: Arc<RefusalLogs>,
    ) -> Self {
        Self {
            listener,
            source,
            max_total: Ord::max(slots / 4, 1),
            refusals,
            state: Mutex::new(ApprovalWaitState::NotAsked),
        }
    }

    /// Whether this call granted the longer deadline
    fn begin(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !matches!(*state, ApprovalWaitState::NotAsked) {
            return false;
        }
        let slot = self.listener.try_acquire_within(
            self.source,
            MAX_APPROVAL_WAITS_PER_SOURCE,
            self.max_total,
        );
        let granted = slot.is_some();
        *state = ApprovalWaitState::Decided(slot);
        drop(state);
        if !granted && let Some(refused) = self.refusals.approval_wait.note() {
            info!(source = %self.source, refused, "Too many logins waiting for a web approval, keeping the normal login deadline");
        }
        granted
    }

    fn end(&self) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = ApprovalWaitState::Over;
    }
}

/// Gives up the claim when the connection ends. Clones of its [`PreAuth`] can
/// outlive it, for example in the login's stored state
struct ApprovalWaitGuard(Arc<ApprovalWait>);

impl Drop for ApprovalWaitGuard {
    fn drop(&mut self) {
        self.0.end();
    }
}

impl PreAuth {
    /// Releases the slot and removes the deadline. Call it only when every
    /// required factor is accepted and the protocol has taken the login.
    /// Idempotent
    pub fn login_finished(&self) {
        self.approval_wait.end();
        self.deadline.send_replace(None);
    }

    /// Whether the listener closed the connection to make room for another.
    /// Says nothing about the client: any client's connection may be chosen
    pub fn evicted(&self) -> bool {
        self.evicted.load(Ordering::SeqCst)
    }

    /// Moves the deadline to `window` from now, for a login that the user
    /// approves out of band. The connection keeps its slot. Only a connection's
    /// first call counts, so a client that asks again does not hold the slot
    /// longer. At most `MAX_APPROVAL_WAITS_PER_SOURCE` connections per source
    /// and a quarter of the listener's slots hold the longer deadline. Past
    /// that, the connection keeps the deadline it has
    pub fn awaiting_approval(&self, window: Duration) {
        if !self.approval_wait.begin() {
            return;
        }
        let extended = Instant::now() + window;
        self.deadline.send_if_modified(|deadline| match deadline {
            Some(deadline) if *deadline < extended => {
                *deadline = extended;
                true
            }
            _ => false,
        });
    }
}

#[cfg(any(test, feature = "test-util"))]
impl PreAuth {
    /// A connection's slot that no listener holds, for tests (here and, with
    /// the `test-util` feature, in other crates)
    pub fn for_test() -> Self {
        Self::for_test_on(
            &Arc::default(),
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            4,
        )
    }

    /// Like [`Self::for_test`], sharing the approval waits of a listener with
    /// `slots` slots
    fn for_test_on(listener: &Arc<SourceSlots>, source: IpAddr, slots: usize) -> Self {
        Self {
            deadline: Arc::new(watch::channel(Some(Instant::now())).0),
            evicted: Arc::default(),
            approval_wait: Arc::new(ApprovalWait::new(
                listener.clone(),
                source,
                slots,
                Arc::default(),
            )),
        }
    }

    /// Whether the login is finished
    pub fn is_over(&self) -> bool {
        self.deadline.borrow().is_none()
    }
}

/// The limits and address blocks for connections that haven't authenticated
#[async_trait]
pub trait PreAuthPolicy: Send + Sync {
    // read on every connection, must be cheap
    async fn limits(&self) -> Result<PreAuthLimits, WarpgateError>;

    async fn is_blocked(&self, ip: IpAddr) -> Result<bool, WarpgateError>;
}

/// Runs a listener and spawns a handler task per connection. Reads PROXY
/// headers if enabled. Refuses blocked addresses and connections past their
/// source's unauthenticated slots.
///
/// An unauthenticated connection is closed at its deadline, or when the
/// listener needs its slot, by dropping the handler's future. The future must
/// therefore own the connection. Any task that it spawns must end when the
/// future is dropped
pub async fn accept_loop<S, F, Fut>(
    tokio_task_name: &str,
    mut listener: S,
    proxy_protocol: bool,
    first_speaker: FirstSpeaker,
    policy: Arc<dyn PreAuthPolicy>,
    handler: F,
) where
    S: Stream<Item = TcpStream> + Unpin,
    F: Fn(TcpStream, SocketAddr, PreAuth) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let setups = connection_setup_slots();
    let unauthenticated = Arc::new(Unauthenticated::default());
    let sources = Arc::new(SourceSlots::default());
    let approval_waits = Arc::new(SourceSlots::default());
    let refusals = Arc::new(RefusalLogs::default());
    loop {
        let Ok(setup_slot) = setups.clone().acquire_owned().await else {
            // never happens
            return;
        };
        let Some(mut stream) = listener.next().await else {
            return;
        };
        let handler = handler.clone();
        let unauthenticated = unauthenticated.clone();
        let sources = sources.clone();
        let approval_waits = approval_waits.clone();
        let refusals = refusals.clone();
        let policy = policy.clone();
        let spawned = tokio::task::Builder::new()
            .name(tokio_task_name)
            .spawn(async move {
                let Some(remote_address) =
                    accept_client(&mut stream, proxy_protocol, first_speaker).await
                else {
                    return;
                };
                let limits = match policy.limits().await {
                    Ok(limits) => limits,
                    Err(error) => {
                        if let Some(refused) = refusals.limits_unreadable.note() {
                            error!(%error, %remote_address, refused, "Could not read the connection limits, refusing");
                        }
                        return;
                    }
                };
                let Some(source_slot) =
                    sources.try_acquire(remote_address.ip(), limits.slots_per_source)
                else {
                    if let Some(refused) = refusals.source_full.note() {
                        info!(%remote_address, refused, "Too many connections from this source waiting to authenticate, refusing");
                    }
                    return;
                };
                match policy.is_blocked(remote_address.ip()).await {
                    Ok(false) => {}
                    Ok(true) => {
                        debug!(%remote_address, "Refusing a connection from a blocked address");
                        return;
                    }
                    Err(error) => {
                        if let Some(refused) = refusals.block_check_failed.note() {
                            error!(%error, %remote_address, refused, "Could not check the address for blocks, refusing");
                        }
                        return;
                    }
                }
                // Taken after the block check. A blocked address must not close
                // another connection
                let (slot, mut evicted) = unauthenticated.enter(source_slot.source, limits.slots);
                drop(setup_slot);

                // `changed()` can't fail while this task holds the sender
                let deadline = Arc::new(watch::channel(Some(Instant::now() + limits.timeout)).0);
                let mut deadline_changes = deadline.subscribe();
                let pre_auth = PreAuth {
                    deadline: deadline.clone(),
                    evicted: Arc::default(),
                    approval_wait: Arc::new(ApprovalWait::new(
                        approval_waits,
                        source_slot.source,
                        limits.slots,
                        refusals.clone(),
                    )),
                };
                let _approval_wait = ApprovalWaitGuard(pre_auth.approval_wait.clone());
                let mut connection =
                    Box::pin(handler(stream, remote_address, pre_auth.clone()));
                loop {
                    let due = *deadline_changes.borrow_and_update();
                    let Some(due) = due else {
                        break;
                    };
                    tokio::select! {
                        // When several branches are ready, the deadline is checked last
                        biased;
                        result = &mut connection => {
                            log_failure(result);
                            return;
                        }
                        _ = deadline_changes.changed() => {}
                        _ = &mut evicted => {
                            pre_auth.evicted.store(true, Ordering::SeqCst);
                            drop(connection);
                            if let Some(closed) = refusals.evicted.note() {
                                info!(%remote_address, closed, "Closed an unauthenticated connection to admit a new one");
                            }
                            return;
                        }
                        () = tokio::time::sleep_until(due) => {
                            drop(connection);
                            info!(%remote_address, "Closed a connection that did not authenticate in time");
                            return;
                        }
                    }
                }
                drop((slot, source_slot));
                log_failure(connection.await);
            });
        if let Err(error) = spawned {
            error!(%error, "Failed to spawn a connection task");
        }
    }
}

fn log_failure(result: anyhow::Result<()>) {
    if let Err(error) = result {
        error!(%error, "Connection handling failed");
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
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn slots_before_sign_in_follow_the_open_files_limit() {
        for (configured, open_files, slots) in [
            (256, 1 << 20, 256),
            (256, 1024, 256),
            (256, 512, 128),
            (4096, 1024, 256),
            (256, 0, 1),
        ] {
            assert_eq!(
                slots_within_open_files(configured, open_files),
                slots,
                "{configured} configured, {open_files} open files"
            );
        }
        // This process's own limit is readable and applied.
        #[cfg(unix)]
        assert!(pre_auth_slots(usize::MAX) < usize::MAX);
    }

    const V1_HEADER: &[u8] = b"PROXY TCP4 1.2.3.4 5.6.7.8 1111 2222\r\n";

    /// Runs `accept_client` against a client that writes `payload` and then hangs up
    /// unless `keep_open` holds it.
    async fn accept(payload: &'static [u8], keep_open: bool) -> Option<SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let mut client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(payload).await.unwrap();
            stream.flush().await.unwrap();
            if keep_open {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        let (mut stream, _) = listener.accept().await.unwrap();
        if !keep_open {
            // The close has to be there before the check that looks for it.
            (&mut client).await.unwrap();
        }
        let result = accept_client(&mut stream, true, FirstSpeaker::Client).await;
        client.abort();
        result
    }

    #[test]
    fn refusal_reports_are_rate_bounded_and_carry_the_count() {
        let log = RefusalLog::default();
        // The first refusal reports at once; the rest within the interval stay quiet.
        assert_eq!(log.note(), Some(1));
        assert_eq!(log.note(), None);
        assert_eq!(log.note(), None);
        // Once the interval has passed, the next report carries what was refused since.
        *log.last.lock().unwrap() = Instant::now().checked_sub(REFUSAL_LOG_INTERVAL * 2);
        assert_eq!(log.note(), Some(3));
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

        let mut client = tokio::spawn(async move {
            let stream = TcpStream::connect(address).await.unwrap();
            tokio::time::sleep(close_after.unwrap_or(Duration::from_secs(5))).await;
            drop(stream);
        });

        let (mut stream, _) = listener.accept().await.unwrap();
        if close_after == Some(Duration::ZERO) {
            // "At once" means before the check starts: on a busy machine the
            // client may need longer than the check waits.
            (&mut client).await.unwrap();
        }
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

    struct FakePolicy {
        limits: PreAuthLimits,
        blocked: AtomicBool,
        /// Every connection's, in the order they were admitted
        pre_auths: Mutex<Vec<PreAuth>>,
    }

    impl FakePolicy {
        fn evicted(&self) -> Vec<bool> {
            self.pre_auths
                .lock()
                .unwrap()
                .iter()
                .map(PreAuth::evicted)
                .collect()
        }
    }

    #[async_trait]
    impl PreAuthPolicy for FakePolicy {
        async fn limits(&self) -> Result<PreAuthLimits, WarpgateError> {
            Ok(self.limits)
        }

        async fn is_blocked(&self, _: IpAddr) -> Result<bool, WarpgateError> {
            Ok(self.blocked.load(Ordering::SeqCst))
        }
    }

    /// The handler finishes the login when the client sends `x`. It starts
    /// an approval wait of [`APPROVAL_WINDOW`] when the client sends `a`. It
    /// answers every message with one byte. A test that has read the answer
    /// knows that the message took effect
    async fn serve(limits: PreAuthLimits) -> (SocketAddr, Arc<FakePolicy>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener)
            .filter_map(|stream| std::future::ready(stream.ok()));
        let policy = Arc::new(FakePolicy {
            limits,
            blocked: AtomicBool::new(false),
            pre_auths: Mutex::default(),
        });
        let pre_auths = policy.clone();
        tokio::spawn(accept_loop(
            "test",
            incoming,
            false,
            FirstSpeaker::Client,
            policy.clone(),
            move |mut stream: TcpStream, _, pre_auth: PreAuth| {
                pre_auths.pre_auths.lock().unwrap().push(pre_auth.clone());
                async move {
                    let mut buf = [0u8; 16];
                    loop {
                        let n = stream.read(&mut buf).await?;
                        if n == 0 {
                            return Ok(());
                        }
                        let received = || buf.iter().take(n);
                        if received().any(|b| *b == b'x') {
                            pre_auth.login_finished();
                        }
                        if received().any(|b| *b == b'a') {
                            pre_auth.awaiting_approval(APPROVAL_WINDOW);
                        }
                        stream.write_all(b"k").await?;
                    }
                }
            },
        ));
        (address, policy)
    }

    const APPROVAL_WINDOW: Duration = Duration::from_millis(1500);

    /// Long enough for a loaded machine. A wait for an expected event ends
    /// when the event happens
    const PATIENCE: Duration = Duration::from_secs(10);

    /// Connects without waiting for the listener to admit the connection
    async fn dial(address: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(b"hi").await.unwrap();
        stream
    }

    /// Connects and returns once the connection holds its slots
    async fn connect(address: SocketAddr) -> TcpStream {
        let mut stream = dial(address).await;
        answered(&mut stream).await;
        stream
    }

    /// Returns once the handler has acted on `message`
    async fn send(stream: &mut TcpStream, message: &[u8]) {
        stream.write_all(message).await.unwrap();
        answered(stream).await;
    }

    async fn answered(stream: &mut TcpStream) {
        let read = timeout(PATIENCE, stream.read_exact(&mut [0u8; 1])).await;
        read.expect("no answer from the handler").unwrap();
    }

    /// The server closes without reading everything. The client may see a reset
    /// instead of EOF
    async fn closed_within(stream: &mut TcpStream, wait: Duration) -> bool {
        matches!(
            timeout(wait, stream.read(&mut [0u8; 1])).await,
            Ok(Ok(0) | Err(_))
        )
    }

    async fn closed(stream: &mut TcpStream) -> bool {
        closed_within(stream, PATIENCE).await
    }

    async fn stays_open(stream: &mut TcpStream) -> bool {
        !closed_within(stream, Duration::from_millis(100)).await
    }

    const fn limits(slots: usize, timeout: Duration) -> PreAuthLimits {
        PreAuthLimits {
            slots,
            slots_per_source: slots,
            timeout,
        }
    }

    #[tokio::test]
    async fn a_full_listener_closes_its_oldest_unauthenticated_connection() {
        let (address, policy) = serve(PreAuthLimits {
            slots: 2,
            slots_per_source: 8,
            timeout: Duration::from_secs(60),
        })
        .await;

        let mut authenticated = connect(address).await;
        send(&mut authenticated, b"x").await;
        let mut oldest = connect(address).await;
        let mut second = connect(address).await;
        let mut newest = connect(address).await;

        assert!(closed(&mut oldest).await);
        for open in [&mut authenticated, &mut second, &mut newest] {
            assert!(stays_open(open).await);
        }
        assert_eq!(policy.evicted(), [false, true, false, false]);
    }

    #[tokio::test]
    async fn one_source_cannot_take_every_slot() {
        let (address, _) = serve(PreAuthLimits {
            slots: 4,
            slots_per_source: 2,
            timeout: Duration::from_secs(60),
        })
        .await;
        let mut first = connect(address).await;
        let _second = connect(address).await;
        assert!(closed(&mut dial(address).await).await);

        send(&mut first, b"x").await;
        connect(address).await;
    }

    #[test]
    fn a_full_listener_closes_the_oldest_connection_of_its_busiest_source() {
        let connections = Arc::new(Unauthenticated::default());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (_lone, mut lone_evicted) = connections.enter(ip("10.0.0.1"), 3);
        let (_older, mut older_evicted) = connections.enter(ip("10.0.0.2"), 3);
        let (_newer, mut newer_evicted) = connections.enter(ip("10.0.0.2"), 3);
        let _admitted = connections.enter(ip("10.0.0.3"), 3);

        assert!(older_evicted.try_recv().is_ok());
        assert!(lone_evicted.try_recv().is_err());
        assert!(newer_evicted.try_recv().is_err());
    }

    #[test]
    fn source_slots_count_an_ipv6_56_as_one_source() {
        let sources = Arc::new(SourceSlots::default());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let first = sources.try_acquire(ip("2001:db8::1"), 1);
        assert!(first.is_some());
        assert!(sources.try_acquire(ip("2001:db8:0:ff::2"), 1).is_none());
        assert!(sources.try_acquire(ip("2001:db8:0:100::1"), 1).is_some());
        let mapped = sources.try_acquire(ip("::ffff:10.0.0.1"), 1);
        assert!(mapped.is_some());
        assert!(sources.try_acquire(ip("10.0.0.1"), 1).is_none());
        drop(mapped);

        drop(first);
        assert!(sources.try_acquire(ip("2001:db8::2"), 1).is_some());
        assert!(sources.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn blocked_address_is_refused() {
        let (address, policy) = serve(limits(2, Duration::from_secs(60))).await;
        policy.blocked.store(true, Ordering::SeqCst);
        assert!(closed(&mut dial(address).await).await);
    }

    #[tokio::test]
    async fn only_a_connection_still_unauthenticated_at_the_deadline_is_closed() {
        let (address, policy) = serve(limits(3, Duration::from_secs(1))).await;
        let mut authenticated = connect(address).await;
        send(&mut authenticated, b"x").await;
        // Its deadline is later than the deadline of `authenticated`
        let mut idle = connect(address).await;

        assert!(closed(&mut idle).await);
        assert!(stays_open(&mut authenticated).await);
        assert_eq!(policy.evicted(), [false, false]);
    }

    /// Traffic without a finished login does not move the deadline.
    #[tokio::test]
    async fn a_connection_still_authenticating_at_the_bound_is_closed() {
        let (address, _) = serve(limits(2, Duration::from_millis(1000))).await;
        let started = Instant::now();
        let mut stream = connect(address).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        send(&mut stream, b"hi").await;

        assert!(closed(&mut stream).await);
        let open_for = started.elapsed();
        assert!(open_for >= Duration::from_millis(1000), "{open_for:?}");
        assert!(
            open_for < Duration::from_millis(1500),
            "the bound was restarted: {open_for:?}"
        );
    }

    #[tokio::test]
    async fn the_slot_is_released_when_authentication_succeeds() {
        let (address, policy) = serve(limits(1, Duration::from_secs(60))).await;
        let mut first = connect(address).await;
        assert!(closed(&mut dial(address).await).await);

        send(&mut first, b"x").await;
        let _second = connect(address).await;
        assert!(stays_open(&mut first).await);
        assert_eq!(policy.evicted(), [false, false]);
    }

    /// A third connection of the source keeps the normal deadline, also when
    /// it asks again. One that closes frees its share, although the policy here
    /// still holds a clone of its [`PreAuth`], as a login's stored state does.
    #[tokio::test]
    async fn the_web_approval_extension_is_limited_per_source() {
        let (address, policy) = serve(limits(100, Duration::from_millis(500))).await;
        let mut first = connect(address).await;
        let mut second = connect(address).await;
        let mut third = connect(address).await;
        for stream in [&mut first, &mut second, &mut third] {
            send(stream, b"a").await;
        }
        send(&mut third, b"a").await;

        assert!(closed_within(&mut third, Duration::from_millis(900)).await);
        assert!(stays_open(&mut first).await);
        assert!(stays_open(&mut second).await);

        drop(first);
        let held = || {
            let pre_auths = policy.pre_auths.lock().unwrap();
            let waits = &pre_auths.first().unwrap().approval_wait.listener;
            waits.0.lock().unwrap().values().sum::<usize>()
        };
        timeout(PATIENCE, async {
            while held() > 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the closed connection kept its share");
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    /// Whether `pre_auth` gets the longer deadline when it asks
    fn is_extended(pre_auth: &PreAuth) -> bool {
        let before = *pre_auth.deadline.borrow();
        pre_auth.awaiting_approval(APPROVAL_WINDOW);
        *pre_auth.deadline.borrow() > before
    }

    #[test]
    fn at_most_two_connections_per_source_hold_the_web_approval_extension() {
        let listener = Arc::new(SourceSlots::default());
        let connection = |source| PreAuth::for_test_on(&listener, source, 100);
        let [first, second, third] = [(); 3].map(|()| connection(ip(1)));
        assert!(is_extended(&first));
        assert!(is_extended(&second));
        assert!(!is_extended(&third));

        // Another source is unaffected
        assert!(is_extended(&connection(ip(2))));

        // A finished login frees its share for a connection that has not asked
        // yet. One already refused stays refused
        first.login_finished();
        assert!(!is_extended(&third));
        assert!(is_extended(&connection(ip(1))));

        // A login that is over takes no share
        let over = connection(ip(3));
        over.login_finished();
        over.awaiting_approval(APPROVAL_WINDOW);
        assert!(over.is_over());
        assert!(!listener.0.lock().unwrap().contains_key(&ip(3)));
    }

    #[test]
    fn at_most_a_quarter_of_the_gate_holds_the_web_approval_extension() {
        let listener = Arc::new(SourceSlots::default());
        // 8 slots: 2 connections in all, whatever their sources
        let [a, b, c, d] = [1, 2, 3, 4].map(|n| PreAuth::for_test_on(&listener, ip(n), 8));
        assert!(is_extended(&a));
        assert!(is_extended(&b));
        assert!(!is_extended(&c));

        a.login_finished();
        assert!(is_extended(&d));

        // At least one, for the smallest listener
        let listener = Arc::new(SourceSlots::default());
        let [a, b] = [1, 2].map(|n| PreAuth::for_test_on(&listener, ip(n), 1));
        assert!(is_extended(&a));
        assert!(!is_extended(&b));
    }

    #[tokio::test]
    async fn approval_wait_extends_the_deadline_once() {
        let timeout = Duration::from_millis(500);
        let (address, _) = serve(limits(2, timeout)).await;
        let started = Instant::now();
        let mut waiting = connect(address).await;
        send(&mut waiting, b"a").await;

        // The second request comes 1 s in. A window counted from it would
        // end 1 s later
        tokio::time::sleep(Duration::from_secs(1)).await;
        send(&mut waiting, b"a").await;

        assert!(closed(&mut waiting).await);
        let open_for = started.elapsed();
        assert!(open_for >= APPROVAL_WINDOW, "closed after {open_for:?}");
        assert!(
            open_for < APPROVAL_WINDOW + Duration::from_millis(900),
            "closed after {open_for:?}"
        );
    }
}
