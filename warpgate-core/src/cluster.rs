use std::future::Future;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use futures::future::join_all;
use futures::{SinkExt, StreamExt};
use poem::IntoResponse;
use poem::web::websocket::{Message, WebSocket};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Alias, Expr, ExprTrait, IntoCondition, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QuerySelect,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{Mutex, broadcast};
use tokio::time::timeout;
use tracing::{info, warn};
use uuid::Uuid;
use warpgate_ca::{CLUSTER_TLS_SNI_NAME, ClusterTlsIdentity};
use warpgate_common::http_headers::X_WARPGATE_CLUSTER_NODE;
use warpgate_common::{NodeId, Protocol, UserId, UserSessionId, WarpgateError};
use warpgate_db_entities::{HttpSession, Node, Parameters, TargetSession, UserSession};
use warpgate_tls::configure_cluster_tls_connector;

use crate::SessionsFilter;
use crate::live_streams::LiveStreamsQuery;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
pub const REAP_INTERVAL: Duration = Duration::from_secs(15);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(30);
/// A node reaps only if its own last heartbeat succeeded this recently. A
/// heartbeat that hangs instead of failing never breaks the streak, so the
/// streak alone would let a node that can no longer write its row go on
/// judging its peers dead. Two intervals allow one slow write.
const REAP_NEEDS_HEARTBEAT_WITHIN: Duration = Duration::from_secs(2 * HEARTBEAT_INTERVAL.as_secs());

/// A node whose last successful heartbeat is older than this can no longer
/// write its own database. The liveness endpoint reports it as stale, so the
/// orchestrator restarts the node instead of leaving it serving errors. A
/// node with no successful heartbeat yet counts its age from startup, which
/// makes this the startup grace too.
pub const HEARTBEAT_STALE_AFTER: Duration = Duration::from_secs(90);

/// The age of this node's last successful heartbeat, read from memory only:
/// a database that is locked must not make the liveness check hang.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatHealth {
    pub age_seconds: u64,
    pub stale: bool,
}

pub(crate) fn heartbeat_health_at(
    last_success: Option<Instant>,
    started: Instant,
    now: Instant,
) -> HeartbeatHealth {
    let age = now.saturating_duration_since(last_success.unwrap_or(started));
    HeartbeatHealth {
        age_seconds: age.as_secs(),
        stale: age > HEARTBEAT_STALE_AFTER,
    }
}

/// A node may reap its peers only after its own heartbeat has been succeeding
/// without a break for a full [`HEARTBEAT_TIMEOUT`]. After a database outage
/// that hit every node, the first node back would otherwise find every peer's
/// row stale and reap it before the peer could heartbeat again, ending
/// sessions of healthy nodes. The wait gives each peer a full timeout window
/// to write its row. The last success must also be recent (see
/// [`REAP_NEEDS_HEARTBEAT_WITHIN`]): a hung heartbeat keeps its streak.
pub(crate) fn may_reap_at(
    streak_start: Option<Instant>,
    last_success: Option<Instant>,
    now: Instant,
) -> bool {
    streak_start.is_some_and(|start| now.saturating_duration_since(start) >= HEARTBEAT_TIMEOUT)
        && last_success
            .is_some_and(|last| now.saturating_duration_since(last) <= REAP_NEEDS_HEARTBEAT_WITHIN)
}

/// An interval for a periodic database task. A run that overruns its period
/// delays the next one instead of triggering a burst of catch-up runs: with
/// tokio's default, a task slower than its period runs back to back and can
/// hold SQLite's write lock almost continuously.
pub fn db_task_interval(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

/// When this node last wrote its heartbeat, kept in an atomic so the
/// liveness check never waits on a lock or the database.
pub(crate) struct HeartbeatClock {
    started: Instant,
    /// Milliseconds after `started` of the last success, or `NEVER`.
    last_success_ms: AtomicU64,
    /// Milliseconds after `started` of the first success after the last
    /// failure, or `NEVER`: when the current unbroken run of successes began.
    streak_start_ms: AtomicU64,
}

impl HeartbeatClock {
    const NEVER: u64 = u64::MAX;

    pub(crate) fn new() -> Self {
        Self {
            started: Instant::now(),
            last_success_ms: AtomicU64::new(Self::NEVER),
            streak_start_ms: AtomicU64::new(Self::NEVER),
        }
    }

    fn instant_of(&self, ms: &AtomicU64) -> Option<Instant> {
        match ms.load(Ordering::Relaxed) {
            Self::NEVER => None,
            ms => Some(self.started + Duration::from_millis(ms)),
        }
    }

    pub(crate) fn record_success(&self) {
        let ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(Self::NEVER - 1);
        self.last_success_ms.store(ms, Ordering::Relaxed);
        // Later successes keep the start of the current streak
        let _ = self.streak_start_ms.compare_exchange(
            Self::NEVER,
            ms,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    pub(crate) fn record_failure(&self) {
        self.streak_start_ms.store(Self::NEVER, Ordering::Relaxed);
    }

    /// Whether this node's own heartbeat has been unbroken long enough, and
    /// is recent enough, for it to judge its peers dead: see [`may_reap_at`].
    pub(crate) fn may_reap(&self) -> bool {
        may_reap_at(
            self.instant_of(&self.streak_start_ms),
            self.instant_of(&self.last_success_ms),
            Instant::now(),
        )
    }

    pub(crate) fn health(&self) -> HeartbeatHealth {
        heartbeat_health_at(
            self.instant_of(&self.last_success_ms),
            self.started,
            Instant::now(),
        )
    }
}

/// How long a message to another node may take in all, and how long this node
/// tries to connect to one.
pub const NOTIFICATION_TIMEOUT: Duration = Duration::from_secs(10);
pub const NOTIFICATIONS_ROUTE: &str = "/cluster/notifications";
pub const CLOSE_SESSIONS_ROUTE: &str = "/cluster/close-sessions";
pub const LIVE_STREAMS_ROUTE: &str = "/cluster/live-streams";

/// A refresh notification sent between nodes, used to feed UI update websockets
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClusterNotification {
    SessionsChanged,
    SessionApprovalsChanged,
    /// Access may have been taken away: re-check the live proxied HTTP requests
    /// ([`crate::Services::reauthorize_live_streams`]).
    LiveStreamsReauthorize,
    WebAuthRequested {
        session_id: UserSessionId,
        user_id: UserId,
    },
}

pub struct RemoteNode {
    pub address: String,
    /// SPKI pin from the node's registry row; peer TLS verification fails
    /// closed when a node has not published one.
    pub tls_spki_sha256: Option<String>,
}

impl From<Node::Model> for RemoteNode {
    fn from(node: Node::Model) -> Self {
        Self {
            address: node.address,
            tls_spki_sha256: node.tls_spki_sha256,
        }
    }
}

/// Which node owns a node-local resource (an in-progress recording, a live
/// session, an auth state)
pub enum Owner {
    Local,
    Remote(RemoteNode),
}

pub struct PeerConnection {
    pub tls: rustls::ClientConfig,
    pub addrs: Vec<SocketAddr>,
    pub port: u16,
}

/// Cluster identity, registers our ephemeral identity in the node list
pub struct Cluster {
    pub node_id: NodeId,
    /// Peer auth certificate issued for this process
    pub tls_identity: ClusterTlsIdentity,
    db: DatabaseConnection,
    /// Peer address (host:port)
    address: String,
    hostname: String,
    /// cached warpgate root CA
    ca_certificate_pem: String,
    notifications: broadcast::Sender<ClusterNotification>,
    /// Held across every write of this node's row. A heartbeat racing
    /// `shutdown` would otherwise re-register the node after its row is deleted
    deregistered: Mutex<bool>,
    heartbeat_clock: HeartbeatClock,
}

impl Cluster {
    pub async fn new(db: DatabaseConnection, http_port: u16) -> Result<Self, WarpgateError> {
        let params = Parameters::Entity::get(&db).await?;
        Ok(Self {
            node_id: NodeId(Uuid::new_v4()),
            tls_identity: ClusterTlsIdentity::issue(
                &params.ca_certificate_pem,
                &params.ca_private_key_pem,
            )?,
            address: advertised_peer_address(http_port)?,
            hostname: std::net::hostname()?.to_string_lossy().to_string(),
            ca_certificate_pem: params.ca_certificate_pem,
            notifications: broadcast::channel(256).0,
            deregistered: Mutex::new(false),
            heartbeat_clock: HeartbeatClock::new(),
            db,
        })
    }

    pub fn notify_global(self: &Arc<Self>, msg: ClusterNotification) {
        self.deliver_local(msg.clone());
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.for_each_peer(|peer| this.post_to_peer(peer.into(), NOTIFICATIONS_ROUTE, &msg))
                .await;
        });
    }

    pub fn deliver_local(&self, msg: ClusterNotification) {
        let _ = self.notifications.send(msg);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ClusterNotification> {
        self.notifications.subscribe()
    }

    pub async fn close_sessions_on_peers(&self, scope: &SessionsFilter) {
        self.for_each_peer(|peer| self.post_to_peer(peer.into(), CLOSE_SESSIONS_ROUTE, scope))
            .await;
    }

    /// Whether another node runs a live proxied request matching `query`. Every
    /// registered node has to say no: one that is unreachable, too old to know
    /// the question or not reaped yet counts as running one.
    pub(crate) async fn live_streams_on_peers(
        &self,
        query: &LiveStreamsQuery,
    ) -> Result<bool, WarpgateError> {
        let peers = Node::Entity::find()
            .filter(Node::Column::Id.ne(self.node_id))
            .count(&self.db)
            .await?;
        if peers == 0 {
            return Ok(false);
        }
        let answers = self
            .for_each_peer(|peer| async move {
                let running = self
                    .peer_request(
                        &peer.into(),
                        reqwest::Method::POST,
                        &format!("/@warpgate/admin/api{LIVE_STREAMS_ROUTE}"),
                    )
                    .await?
                    .json(query)
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<bool>()
                    .await?;
                Ok::<_, WarpgateError>(running)
            })
            .await;
        Ok((answers.len() as u64) < peers || answers.iter().any(|(_, running)| *running))
    }

    // TODO: client pool
    async fn post_to_peer(
        &self,
        peer: RemoteNode,
        route: &str,
        body: &impl Serialize,
    ) -> Result<(), WarpgateError> {
        self.peer_request(
            &peer,
            reqwest::Method::POST,
            &format!("/@warpgate/admin/api{route}"),
        )
        .await?
        .json(body)
        .send()
        .await?
        .error_for_status()?;
        Ok(())
    }

    /// Run fn against every node with a timeout (best effort)
    pub async fn for_each_peer<T, E, Fut>(&self, f: impl Fn(Node::Model) -> Fut) -> Vec<(String, T)>
    where
        E: std::fmt::Display,
        Fut: Future<Output = Result<T, E>>,
    {
        let peers = match alive_nodes(&self.db).await {
            Ok(peers) => peers,
            Err(error) => {
                warn!(%error, "Failed to list cluster nodes");
                return vec![];
            }
        };
        join_all(
            peers
                .into_iter()
                .filter(|peer| peer.id != self.node_id)
                .map(|peer| {
                    let hostname = peer.hostname.clone();
                    let call = f(peer);
                    async move {
                        match timeout(NOTIFICATION_TIMEOUT, call).await {
                            Ok(Ok(result)) => Some((hostname, result)),
                            Ok(Err(error)) => {
                                warn!(node = %hostname, %error, "Cluster node request failed");
                                None
                            }
                            Err(_) => {
                                warn!(node = %hostname, "Cluster node request timed out");
                                None
                            }
                        }
                    }
                }),
        )
        .await
        .into_iter()
        .flatten()
        .collect()
    }

    pub async fn peer_request(
        &self,
        peer: &RemoteNode,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::RequestBuilder, WarpgateError> {
        let PeerConnection { tls, addrs, port } = self.peer_connection(peer).await?;
        #[allow(clippy::disallowed_methods)] // peers use the cluster's pinned TLS
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .resolve_to_addrs(CLUSTER_TLS_SNI_NAME, &addrs)
            .connect_timeout(NOTIFICATION_TIMEOUT)
            .build()?;
        Ok(client
            .request(
                method,
                format!("https://{CLUSTER_TLS_SNI_NAME}:{port}{path}"),
            )
            .header(X_WARPGATE_CLUSTER_NODE.clone(), self.node_id.to_string()))
    }

    pub async fn lookup_by_mtls_fingerprint(
        &self,
        spki_sha256_hex: &str,
    ) -> Result<Option<NodeId>, WarpgateError> {
        Ok(alive_nodes(&self.db)
            .await?
            .into_iter()
            .find(|node| {
                node.id != self.node_id && node.tls_spki_sha256.as_deref() == Some(spki_sha256_hex)
            })
            .map(|node| node.id))
    }

    /// resolve a node UUID into an [Owner::Local]/[Owner::Remote],
    /// handling invalid IDs (warn and fall back to local)
    pub async fn owner(&self, node_id: Option<NodeId>) -> Result<Owner, WarpgateError> {
        let Some(node_id) = node_id else {
            return Ok(Owner::Local);
        };
        if node_id.0.is_nil() || node_id == self.node_id {
            return Ok(Owner::Local);
        }
        let Some(node) = Node::Entity::find_by_id(node_id).one(&self.db).await? else {
            warn!(%node_id, "Owner node is gone from the cluster; serving locally");
            return Ok(Owner::Local);
        };
        Ok(Owner::Remote(node.into()))
    }

    pub async fn peer_connection(
        &self,
        peer: &RemoteNode,
    ) -> Result<PeerConnection, WarpgateError> {
        let Some(pin) = peer.tls_spki_sha256.clone() else {
            return Err(WarpgateError::ClusterPeerUnreachable(format!(
                "{} has no TLS pin",
                peer.address
            )));
        };
        let tls = configure_cluster_tls_connector(
            self.ca_certificate_pem.as_bytes(),
            pin,
            &self.tls_identity,
        )?;
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&peer.address)
            .await
            .map_err(|error| {
                WarpgateError::ClusterPeerUnreachable(format!(
                    "cannot resolve {}: {error}",
                    peer.address
                ))
            })?
            .collect();
        let Some(port) = addrs.first().map(SocketAddr::port) else {
            return Err(WarpgateError::ClusterPeerUnreachable(format!(
                "cannot resolve IP for {}",
                peer.address
            )));
        };
        Ok(PeerConnection { tls, addrs, port })
    }

    /// Registers this node and spawns the heartbeat. The reaper runs in
    /// [`crate::Services::start_cluster`] so it can close what it ends.
    pub async fn start(self: &Arc<Self>) -> Result<(), WarpgateError> {
        self.heartbeat().await?;
        info!(node_id = %self.node_id, address = %self.address, "Joined cluster");

        tokio::spawn({
            let this = Arc::clone(self);
            async move {
                let mut interval = db_task_interval(HEARTBEAT_INTERVAL);
                // The first beat was sent above, so the interval's first tick
                // comes a period from now.
                interval.reset();
                loop {
                    interval.tick().await;
                    if let Err(error) = this.heartbeat().await {
                        this.heartbeat_clock.record_failure();
                        warn!(%error, "Node heartbeat failed");
                    }
                }
            }
        });

        Ok(())
    }

    async fn heartbeat(&self) -> Result<(), WarpgateError> {
        let deregistered = self.deregistered.lock().await;
        if *deregistered {
            return Ok(());
        }
        let model = Node::ActiveModel {
            id: Set(self.node_id),
            address: Set(self.address.clone()),
            hostname: Set(self.hostname.clone()),
            last_seen: Set(OffsetDateTime::now_utc()),
            tls_spki_sha256: Set(Some(self.tls_identity.spki_sha256_hex.clone())),
            encryption_key_fingerprint: Set(warpgate_common::encryption::env_keyring()
                .primary()
                .map(|key| key.fingerprint().to_owned())),
        };
        // Upsert: SeaORM emits `ON CONFLICT DO UPDATE` (Postgres/SQLite) or
        // `ON DUPLICATE KEY UPDATE` (MySQL). `exec_without_returning` avoids the
        // last-insert-id path, which is where MySQL upserts of a non-auto-increment
        // UUID PK misbehave — and we don't need the id anyway.
        Node::Entity::insert(model)
            .on_conflict(
                OnConflict::column(Node::Column::Id)
                    .update_columns([
                        Node::Column::Address,
                        Node::Column::Hostname,
                        Node::Column::LastSeen,
                        Node::Column::TlsSpkiSha256,
                        Node::Column::EncryptionKeyFingerprint,
                    ])
                    .to_owned(),
            )
            .exec_without_returning(&self.db)
            .await?;
        self.heartbeat_clock.record_success();
        Ok(())
    }

    /// How long ago this node last wrote its heartbeat. Lock-free and
    /// database-free, for the liveness endpoint.
    pub fn heartbeat_health(&self) -> HeartbeatHealth {
        self.heartbeat_clock.health()
    }

    /// Whether this node may judge its peers dead and reap them: only after
    /// its own heartbeat has succeeded without a break for a full heartbeat
    /// timeout, and recently (see [`may_reap_at`]).
    pub fn may_reap(&self) -> bool {
        self.heartbeat_clock.may_reap()
    }

    /// Graceful shutdown: end this node's still-open sessions and drop its row, so
    /// a scale-down deregisters immediately instead of waiting for the reaper.
    /// Shared sessions carry no node and pass through untouched.
    pub async fn shutdown(&self) -> Result<(), WarpgateError> {
        end_connection_bound_sessions(&self.db, UserSession::Column::NodeId.eq(self.node_id))
            .await?;
        end_children_of_ended_parents(&self.db).await?;
        let mut deregistered = self.deregistered.lock().await;
        *deregistered = true;
        Node::Entity::delete_by_id(self.node_id)
            .exec(&self.db)
            .await?;
        Ok(())
    }
}

/// Websocket that serves refresh notifications for a page from a cluster notification stream
///
/// The socket is closed at `session_ends_at`, when the browser session it was
/// opened from ends (a fixed time after its sign-in).
pub fn refresh_notification_stream(
    ws: WebSocket,
    mut rx: broadcast::Receiver<ClusterNotification>,
    session_ends_at: Option<std::time::SystemTime>,
    mut filter_map: impl FnMut(ClusterNotification) -> Option<String> + Send + Sync + 'static,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| async move {
        let (mut sink, mut source) = socket.split();
        let session_ended = async move {
            match session_ends_at {
                Some(ends_at) => {
                    let remaining = ends_at
                        .duration_since(std::time::SystemTime::now())
                        .unwrap_or_default();
                    tokio::time::sleep(remaining).await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::pin!(session_ended);
        loop {
            tokio::select! {
                received = rx.recv() => match received {
                    Ok(msg) => {
                        if let Some(text) = filter_map(msg) {
                            sink.send(Message::Text(text)).await?;
                        }
                    }
                    // Every client treats any frame as "refetch", so whatever a
                    // lag dropped is delivered as one blank wake-up
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        sink.send(Message::Text(String::new())).await?;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                // Clients send nothing; the read half only reports that the
                // socket went away, which is when to stop holding a receiver
                incoming = source.next() => match incoming {
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(_)) => {}
                },
                () = session_ended.as_mut() => {
                    let _ = sink.send(Message::Close(None)).await;
                    break;
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    })
}

/// A shared session's row is inserted before the first cookie-session write
/// lands at the end of that request; the grace keeps the orphan sweep from
/// ending a session mid-birth.
const SHARED_SESSION_ORPHAN_GRACE: time::Duration = time::Duration::minutes(5);

/// bound sessions reap 1/2: end user sessions matching filter
async fn end_connection_bound_sessions(
    db: &DatabaseConnection,
    node_filter: impl IntoCondition,
) -> Result<Vec<UserSessionId>, WarpgateError> {
    crate::user_sessions::revoke_open_matching(db, connection_bound_sessions_condition(node_filter))
        .await
}

/// Which open sessions [`end_connection_bound_sessions`] ends, shared with
/// the query-plan test.
fn connection_bound_sessions_condition(node_filter: impl IntoCondition) -> Condition {
    Condition::all()
        .add(node_filter.into_condition())
        .add(UserSession::Column::NodeId.is_not_null())
}

/// End unowned (HTTP browser) sessions whose backing is gone: they are kept
/// alive by their stored cookie sessions, not by any node.
async fn end_sessions_without_cookie(
    db: &DatabaseConnection,
) -> Result<Vec<UserSessionId>, WarpgateError> {
    crate::user_sessions::revoke_open_matching(db, sessions_without_cookie_condition()).await
}

/// Which open sessions [`end_sessions_without_cookie`] ends, shared with the
/// query-plan test.
fn sessions_without_cookie_condition() -> Condition {
    let grace_cutoff = OffsetDateTime::now_utc() - SHARED_SESSION_ORPHAN_GRACE;
    Condition::all()
        .add(UserSession::Column::Protocol.eq(Protocol::Http.name()))
        .add(UserSession::Column::NodeId.is_null())
        .add(UserSession::Column::Started.lt(grace_cutoff))
        .add(
            UserSession::Column::Id.not_in_subquery(
                sea_orm::sea_query::Query::select()
                    .column(HttpSession::Column::UserSessionId)
                    .from(HttpSession::Entity)
                    .and_where(Expr::col(HttpSession::Column::UserSessionId).is_not_null())
                    .to_owned(),
            ),
        )
}

/// End any session that the end of its browser session did not reach. The two end
/// together when every node knows `opened_from`.
async fn end_sessions_opened_from_ended_ones(
    db: &DatabaseConnection,
) -> Result<Vec<UserSessionId>, WarpgateError> {
    crate::user_sessions::revoke_open_matching(db, opened_from_ended_condition()).await
}

/// Which open sessions [`end_sessions_opened_from_ended_ones`] ends, shared with
/// the query-plan test. `EXISTS` for the reason given at
/// [`end_children_of_ended_parents`].
fn opened_from_ended_condition() -> Condition {
    let parent = Alias::new("parent");
    Condition::all()
        .add(UserSession::Column::OpenedFrom.is_not_null())
        .add(Expr::exists(
            sea_orm::sea_query::Query::select()
                .expr(Expr::val(1))
                .from_as(UserSession::Entity, parent.clone())
                .and_where(
                    Expr::col((parent.clone(), UserSession::Column::Id))
                        .equals((UserSession::Entity, UserSession::Column::OpenedFrom)),
                )
                .and_where(Expr::col((parent, UserSession::Column::Ended)).is_not_null())
                .to_owned(),
        ))
}

/// Safety net: no target access may read as open past its parent. The normal
/// end paths close children with their parent in one statement; this catches
/// whatever a crash left behind.
///
/// Written as `EXISTS` on the parent rather than `IN (SELECT id FROM
/// user_sessions WHERE ended IS NOT NULL)`: SQLite planned the `IN` form as a
/// scan of every ended user session, all of history, inside an UPDATE that
/// holds the write lock, every 15 s. This form walks only the open target
/// sessions (m00089's partial index) and looks each parent up by primary key.
async fn end_children_of_ended_parents(db: &DatabaseConnection) -> Result<(), WarpgateError> {
    end_children_of_ended_parents_query().exec(db).await?;
    Ok(())
}

fn end_children_of_ended_parents_query() -> sea_orm::UpdateMany<TargetSession::Entity> {
    TargetSession::Entity::update_many()
        .col_expr(
            TargetSession::Column::Ended,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(TargetSession::Column::Ended.is_null())
        .filter(Expr::exists(
            sea_orm::sea_query::Query::select()
                .expr(Expr::val(1))
                .from(UserSession::Entity)
                .and_where(
                    Expr::col((UserSession::Entity, UserSession::Column::Id))
                        .equals((TargetSession::Entity, TargetSession::Column::UserSessionId)),
                )
                .and_where(
                    Expr::col((UserSession::Entity, UserSession::Column::Ended)).is_not_null(),
                )
                .to_owned(),
        ))
}

pub async fn alive_nodes(db: &DatabaseConnection) -> Result<Vec<Node::Model>, WarpgateError> {
    let cutoff = OffsetDateTime::now_utc() - HEARTBEAT_TIMEOUT;
    Ok(Node::Entity::find()
        .filter(Node::Column::LastSeen.gte(cutoff))
        .all(db)
        .await?)
}

/// Returns the ids of the sessions it ended. Other nodes may still hold live
/// views of them, which the caller closes.
pub async fn reap(db: &DatabaseConnection) -> Result<Vec<UserSessionId>, WarpgateError> {
    let cutoff = OffsetDateTime::now_utc() - HEARTBEAT_TIMEOUT;
    // reap dead nodes
    let dead = Node::Entity::delete_many()
        .filter(Node::Column::LastSeen.lt(cutoff))
        .exec(db)
        .await?
        .rows_affected;
    if dead > 0 {
        warn!(count = dead, "Reaping dead cluster nodes");
    }

    let live: Vec<NodeId> = Node::Entity::find()
        .select_only()
        .column(Node::Column::Id)
        .into_tuple()
        .all(db)
        .await?;

    // At least the current node should have been present - bail
    // intead of ending all sessions
    let mut ended = if live.is_empty() {
        vec![]
    } else {
        end_connection_bound_sessions(db, UserSession::Column::NodeId.is_not_in(live)).await?
    };

    ended.extend(end_sessions_without_cookie(db).await?);
    ended.extend(end_sessions_opened_from_ended_ones(db).await?);
    end_children_of_ended_parents(db).await?;
    Ok(ended)
}

/// Fallback order
/// * WARPGATE_PEER_ADDRESS
/// * POD_IP (kubernetes)
/// * local outbound IP
fn advertised_peer_address(http_port: u16) -> anyhow::Result<String> {
    if let Some(addr) = non_empty_env("WARPGATE_PEER_ADDRESS") {
        return Ok(addr);
    }
    let ip = match non_empty_env("POD_IP") {
        Some(ip) => ip.parse().context("Invalid POD_IP")?,
        None => local_ip()?,
    };

    Ok(SocketAddr::new(ip, http_port).to_string())
}

fn local_ip() -> anyhow::Result<IpAddr> {
    let probe = |bind_ip: &str, peer_ip: &str| -> std::io::Result<IpAddr> {
        let socket = UdpSocket::bind((bind_ip, 0))?;
        socket.connect((peer_ip, 80))?; // no traffic here yet, just a route resolve
        socket.local_addr().map(|a| a.ip())
    };

    probe("0.0.0.0", "1.1.1.1")
        .or_else(|_| probe("::", "2606:4700:4700::1111"))
        .context("Failed to determine local IP address; set WARPGATE_PEER_ADDRESS")
}

/// An environment variable's value, trimmed, or `None` if unset or blank.
fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::ActiveValue::NotSet;
    use sea_orm::Database;
    use warpgate_common::{Protocol, TargetId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    async fn migrated_db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    #[tokio::test]
    async fn heartbeat_after_shutdown_does_not_reregister() {
        let db = migrated_db().await;
        let cluster = Cluster::new(db.clone(), 1).await.unwrap();
        cluster.heartbeat().await.unwrap();
        assert_eq!(Node::Entity::find().all(&db).await.unwrap().len(), 1);

        cluster.shutdown().await.unwrap();
        cluster.heartbeat().await.unwrap();
        assert!(Node::Entity::find().all(&db).await.unwrap().is_empty());
    }

    async fn target_session(db: &DatabaseConnection, parent: Uuid, node_id: Option<Uuid>) -> Uuid {
        let id = Uuid::new_v4();
        TargetSession::Entity::insert(TargetSession::ActiveModel {
            id: Set(warpgate_common::TargetSessionId(id)),
            user_session_id: Set(warpgate_common::UserSessionId(parent)),
            target_snapshot: Set(r#"{"name":"web"}"#.into()),
            target_id: Set(TargetId(Uuid::new_v4())),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            ticket_id: Set(None),
            node_id: Set(node_id.map(NodeId)),
        })
        .exec_without_returning(db)
        .await
        .unwrap();
        id
    }

    async fn is_open(db: &DatabaseConnection, id: Uuid) -> bool {
        TargetSession::Entity::find_by_id(warpgate_common::TargetSessionId(id))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ended
            .is_none()
    }

    async fn user_session_started(
        db: &DatabaseConnection,
        node_id: Option<Uuid>,
        protocol: Protocol,
        started: OffsetDateTime,
    ) -> Uuid {
        let id = Uuid::new_v4();
        UserSession::Entity::insert(UserSession::ActiveModel {
            id: Set(warpgate_common::UserSessionId(id)),
            username: Set(Some("alice".into())),
            user_id: Set(Some(UserId(Uuid::new_v4()))),
            remote_address: Set("127.0.0.1:1".into()),
            started: Set(started),
            ended: Set(None),
            protocol: Set(protocol.to_string()),
            node_id: Set(node_id.map(NodeId)),
            auth_state_node_id: Set(None),
            opened_from: Set(None),
        })
        .exec_without_returning(db)
        .await
        .unwrap();
        id
    }

    async fn user_session(
        db: &DatabaseConnection,
        node_id: Option<Uuid>,
        protocol: Protocol,
    ) -> Uuid {
        user_session_started(db, node_id, protocol, OffsetDateTime::now_utc()).await
    }

    async fn cookie_backing(db: &DatabaseConnection, user_session_id: Uuid) {
        HttpSession::Entity::insert(HttpSession::ActiveModel {
            id: Set(user_session_id.to_string()),
            expires: Set(None),
            data: Set("{}".into()),
            updated: Set(OffsetDateTime::now_utc()),
            user_session_id: Set(Some(warpgate_common::UserSessionId(user_session_id))),
            ..Default::default()
        })
        .exec_without_returning(db)
        .await
        .unwrap();
    }

    async fn is_user_session_open(db: &DatabaseConnection, id: Uuid) -> bool {
        UserSession::Entity::find_by_id(warpgate_common::UserSessionId(id))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ended
            .is_none()
    }

    #[test]
    fn notification_wire_format_is_tagged_by_type() {
        let user_id = UserId(Uuid::new_v4());
        let msg = ClusterNotification::WebAuthRequested {
            session_id: UserSessionId(Uuid::nil()),
            user_id,
        };
        let json = serde_json::to_value(&msg).unwrap();
        assert_eq!(json["type"], "web_auth_requested");
        assert_eq!(json["user_id"], user_id.to_string());
        let plain = serde_json::to_string(&ClusterNotification::SessionsChanged).unwrap();
        assert_eq!(plain, r#"{"type":"sessions_changed"}"#);
        let back: ClusterNotification = serde_json::from_str(&plain).unwrap();
        assert!(matches!(back, ClusterNotification::SessionsChanged));
    }

    #[tokio::test]
    async fn notify_reaches_local_subscribers() {
        let db = migrated_db().await;
        let cluster = Arc::new(Cluster::new(db, 0).await.unwrap());
        let mut rx = cluster.subscribe();
        cluster.notify_global(ClusterNotification::SessionApprovalsChanged);
        assert!(matches!(
            rx.recv().await.unwrap(),
            ClusterNotification::SessionApprovalsChanged
        ));
    }

    #[tokio::test]
    async fn registered_peer_matches_live_pins_of_other_nodes_only() {
        let db = migrated_db().await;
        let a = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
        let b = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
        a.start().await.unwrap();
        b.start().await.unwrap();

        assert_eq!(
            a.lookup_by_mtls_fingerprint(&b.tls_identity.spki_sha256_hex)
                .await
                .unwrap(),
            Some(b.node_id)
        );
        // A node never counts itself as a peer
        assert_eq!(
            a.lookup_by_mtls_fingerprint(&a.tls_identity.spki_sha256_hex)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            a.lookup_by_mtls_fingerprint("not-a-pin").await.unwrap(),
            None
        );

        // A stale heartbeat drops the node out of the peer set
        Node::Entity::update_many()
            .col_expr(
                Node::Column::LastSeen,
                Expr::value(OffsetDateTime::now_utc() - HEARTBEAT_TIMEOUT * 2),
            )
            .filter(Node::Column::Id.eq(b.node_id))
            .exec(&db)
            .await
            .unwrap();
        assert_eq!(
            a.lookup_by_mtls_fingerprint(&b.tls_identity.spki_sha256_hex)
                .await
                .unwrap(),
            None
        );
    }

    async fn register_node(db: &DatabaseConnection) -> Uuid {
        let id = Uuid::new_v4();
        Node::Entity::insert(Node::ActiveModel {
            id: Set(NodeId(id)),
            address: Set("127.0.0.1:8888".into()),
            hostname: Set("live".into()),
            last_seen: Set(OffsetDateTime::now_utc()),
            tls_spki_sha256: NotSet,
            encryption_key_fingerprint: NotSet,
        })
        .exec_without_returning(db)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn reap_ends_connection_bound_sessions_without_a_live_owner() {
        let db = migrated_db().await;
        let live_node = register_node(&db).await;

        let live = user_session(&db, Some(live_node), Protocol::Ssh).await;
        let dead = user_session(&db, Some(Uuid::new_v4()), Protocol::Ssh).await;
        let dead_child = target_session(&db, dead, Some(Uuid::new_v4())).await;
        // What m00072 backfills onto pre-clustering sessions
        let legacy = user_session(&db, Some(Uuid::nil()), Protocol::Ssh).await;
        let shared = user_session(&db, None, Protocol::Http).await;
        cookie_backing(&db, shared).await;
        let shared_child = target_session(&db, shared, None).await;

        reap(&db).await.unwrap();

        assert!(is_user_session_open(&db, live).await);
        assert!(!is_user_session_open(&db, dead).await);
        assert!(!is_open(&db, dead_child).await);
        assert!(!is_user_session_open(&db, legacy).await);
        assert!(is_user_session_open(&db, shared).await);
        assert!(is_open(&db, shared_child).await);
    }

    #[tokio::test]
    async fn reap_keeps_sessions_when_the_node_list_reads_empty() {
        let db = migrated_db().await;

        let id = user_session(&db, Some(Uuid::new_v4()), Protocol::Ssh).await;
        reap(&db).await.unwrap();
        assert!(is_user_session_open(&db, id).await);
    }

    #[tokio::test]
    async fn orphaned_shared_sessions_end_after_the_grace() {
        let db = migrated_db().await;
        register_node(&db).await;
        let stale = OffsetDateTime::now_utc() - SHARED_SESSION_ORPHAN_GRACE * 2;

        let orphan = user_session_started(&db, None, Protocol::Http, stale).await;
        let orphan_child = target_session(&db, orphan, None).await;
        let backed = user_session_started(&db, None, Protocol::Http, stale).await;
        cookie_backing(&db, backed).await;
        // Fresh row whose first cookie write has not landed yet
        let newborn = user_session(&db, None, Protocol::Http).await;

        reap(&db).await.unwrap();

        assert!(!is_user_session_open(&db, orphan).await);
        assert!(!is_open(&db, orphan_child).await);
        assert!(is_user_session_open(&db, backed).await);
        assert!(is_user_session_open(&db, newborn).await);
    }

    /// An HTTP session can be held open by a node-local handle instead of a
    /// stored cookie — a header-borne ticket's. It registers node-owned and so
    /// records an owner, which is what keeps the orphan sweep (whose only
    /// liveness test is a cookie row) from ending it mid-use.
    #[tokio::test]
    async fn node_owned_http_sessions_survive_the_orphan_sweep() {
        let db = migrated_db().await;
        let node = register_node(&db).await;
        let stale = OffsetDateTime::now_utc() - SHARED_SESSION_ORPHAN_GRACE * 2;

        let ticket_session = user_session_started(&db, Some(node), Protocol::Http, stale).await;
        let ticket_child = target_session(&db, ticket_session, Some(node)).await;

        reap(&db).await.unwrap();

        assert!(is_user_session_open(&db, ticket_session).await);
        assert!(is_open(&db, ticket_child).await);
    }

    async fn admitted_by(db: &DatabaseConnection, target_session: Uuid, ticket: Uuid) {
        TargetSession::Entity::update_many()
            .col_expr(TargetSession::Column::TicketId, Expr::value(Some(ticket)))
            .filter(TargetSession::Column::Id.eq(warpgate_common::TargetSessionId(target_session)))
            .exec(db)
            .await
            .unwrap();
    }

    /// Revoking or expiring a ticket must find exactly the open sessions it
    /// admitted: not a password session, not one under another live ticket,
    /// and not one that has already ended.
    #[tokio::test]
    async fn ticket_lookup_finds_only_the_sessions_it_admitted() {
        use warpgate_db_entities::Ticket;

        use crate::approvals::tests::seed_ticket;
        let db = migrated_db().await;
        let now = OffsetDateTime::now_utc();
        let expired = seed_ticket(&db, None, Some(now - time::Duration::minutes(1))).await;
        let live = seed_ticket(&db, None, Some(now + time::Duration::minutes(1))).await;

        let under_expired = user_session_started(&db, None, Protocol::Ssh, now).await;
        admitted_by(&db, target_session(&db, under_expired, None).await, expired).await;
        let under_live = user_session_started(&db, None, Protocol::Ssh, now).await;
        admitted_by(&db, target_session(&db, under_live, None).await, live).await;
        let password = user_session_started(&db, None, Protocol::Ssh, now).await;
        target_session(&db, password, None).await;
        let ended = user_session_started(&db, None, Protocol::Ssh, now).await;
        admitted_by(&db, target_session(&db, ended, None).await, expired).await;
        crate::user_sessions::revoke(&db, UserSessionId(ended))
            .await
            .unwrap();

        let by_expiry = TargetSession::open_user_sessions_admitted_by_tickets(
            &db,
            Ticket::Column::Expiry.lt(now),
        )
        .await
        .unwrap();
        assert_eq!(by_expiry, vec![UserSessionId(under_expired)]);

        let by_id =
            TargetSession::open_user_sessions_admitted_by_tickets(&db, Ticket::Column::Id.eq(live))
                .await
                .unwrap();
        assert_eq!(by_id, vec![UserSessionId(under_live)]);
    }

    #[test]
    fn heartbeat_health_is_fresh_right_after_a_success() {
        let started = Instant::now();
        let now = started + Duration::from_secs(300);
        let health = heartbeat_health_at(Some(now - Duration::from_secs(4)), started, now);
        assert_eq!(
            health,
            HeartbeatHealth {
                age_seconds: 4,
                stale: false
            }
        );
    }

    #[test]
    fn heartbeat_health_goes_stale_past_the_threshold() {
        let started = Instant::now();
        let now = started + Duration::from_secs(600);
        let at_limit = heartbeat_health_at(Some(now - HEARTBEAT_STALE_AFTER), started, now);
        assert!(!at_limit.stale, "exactly at the threshold is still fresh");
        let past = heartbeat_health_at(Some(now - Duration::from_secs(91)), started, now);
        assert_eq!(
            past,
            HeartbeatHealth {
                age_seconds: 91,
                stale: true
            }
        );
    }

    #[test]
    fn heartbeat_health_without_a_success_counts_from_startup() {
        let started = Instant::now();
        let in_grace = heartbeat_health_at(None, started, started + Duration::from_secs(30));
        assert_eq!(
            in_grace,
            HeartbeatHealth {
                age_seconds: 30,
                stale: false
            }
        );
        let after_grace = heartbeat_health_at(None, started, started + Duration::from_secs(120));
        assert_eq!(
            after_grace,
            HeartbeatHealth {
                age_seconds: 120,
                stale: true
            }
        );
    }

    #[test]
    fn the_clock_reports_a_recorded_success_as_fresh() {
        let clock = HeartbeatClock::new();
        assert_eq!(
            clock.health().age_seconds,
            0,
            "no success yet: age counts from startup"
        );
        clock.record_success();
        let health = clock.health();
        assert!(!health.stale);
        assert_eq!(health.age_seconds, 0);
    }

    #[test]
    fn reaping_waits_for_an_unbroken_heartbeat_streak() {
        let now = Instant::now();
        let later = now + HEARTBEAT_TIMEOUT;
        assert!(!may_reap_at(None, Some(later), later));
        assert!(!may_reap_at(Some(now), Some(now), now));
        let almost = now + HEARTBEAT_TIMEOUT - Duration::from_secs(1);
        assert!(!may_reap_at(Some(now), Some(almost), almost));
        assert!(may_reap_at(Some(now), Some(later), later));
    }

    #[test]
    fn a_hung_heartbeat_stops_reaping_though_its_streak_holds() {
        let now = Instant::now();
        let later = now + HEARTBEAT_TIMEOUT + REAP_NEEDS_HEARTBEAT_WITHIN;
        // Last success exactly at the limit still reaps
        assert!(may_reap_at(
            Some(now),
            Some(later - REAP_NEEDS_HEARTBEAT_WITHIN),
            later
        ));
        // One second older: the heartbeat has hung, no error broke the streak
        assert!(!may_reap_at(
            Some(now),
            Some(later - REAP_NEEDS_HEARTBEAT_WITHIN - Duration::from_secs(1)),
            later
        ));
        assert!(!may_reap_at(Some(now), None, later));
    }

    #[test]
    fn a_failed_heartbeat_restarts_the_reap_streak() {
        let clock = HeartbeatClock::new();
        assert!(!clock.may_reap());
        clock.record_success();
        assert!(!clock.may_reap());
        let first = clock.streak_start_ms.load(Ordering::Relaxed);
        // Later successes do not move the streak start
        clock.record_success();
        assert_eq!(clock.streak_start_ms.load(Ordering::Relaxed), first);
        clock.record_failure();
        assert_eq!(
            clock.streak_start_ms.load(Ordering::Relaxed),
            HeartbeatClock::NEVER
        );
        clock.record_success();
        assert!(!clock.may_reap());
    }

    #[tokio::test]
    async fn db_task_intervals_never_run_back_to_back() {
        let interval = db_task_interval(Duration::from_secs(15));
        assert_eq!(
            interval.missed_tick_behavior(),
            tokio::time::MissedTickBehavior::Delay
        );
    }

    /// The safety net closes a child whose parent ended without it (a crash
    /// between the two writes) and leaves the children of open parents alone.
    #[tokio::test]
    async fn unit_safety_net_closes_only_children_of_ended_parents() {
        let db = migrated_db().await;
        let ended_parent = user_session(&db, None, Protocol::MySql).await;
        let leftover = target_session(&db, ended_parent, None).await;
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::Ended,
                Expr::value(OffsetDateTime::now_utc()),
            )
            .filter(UserSession::Column::Id.eq(warpgate_common::UserSessionId(ended_parent)))
            .exec(&db)
            .await
            .unwrap();
        let open_parent = user_session(&db, None, Protocol::MySql).await;
        let live = target_session(&db, open_parent, None).await;

        end_children_of_ended_parents(&db).await.unwrap();

        assert!(!is_open(&db, leftover).await);
        assert!(is_open(&db, live).await);
    }

    /// The reaper's two sweeps run every 15 s, holding SQLite's write lock for
    /// as long as they read. They must reach only open sessions through
    /// m00089's partial indexes, never scan the session history: the
    /// `IN (SELECT id FROM user_sessions ...)` form did, and on a busy install
    /// (35k sessions) held the lock past every writer's busy timeout.
    #[tokio::test]
    async fn unit_reaper_sweeps_read_only_open_sessions() {
        use sea_orm::{ConnectionTrait, DbBackend, QueryTrait, Statement};

        let db = migrated_db().await;
        let plan = |sql: String| {
            let db = &db;
            async move {
                db.query_all_raw(Statement::from_string(
                    DbBackend::Sqlite,
                    format!("EXPLAIN QUERY PLAN {sql}"),
                ))
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.try_get_by_index::<String>(3).unwrap())
                .collect::<Vec<_>>()
            }
        };

        let children = plan(
            end_children_of_ended_parents_query()
                .build(DbBackend::Sqlite)
                .to_string(),
        )
        .await;
        assert!(
            children
                .iter()
                .any(|step| step.contains("idx_target_sessions_open_by_user_session")),
            "{children:?}"
        );
        assert!(
            !children.iter().any(|step| step.starts_with("SCAN")
                && !step.contains("USING INDEX idx_target_sessions_open_by_user_session")),
            "{children:?}"
        );

        for (name, index, condition) in [
            (
                "cookie sweep",
                "idx_user_sessions_open_by_node",
                sessions_without_cookie_condition(),
            ),
            (
                "opened-from sweep",
                "idx_user_sessions_open_by_opened_from",
                opened_from_ended_condition(),
            ),
            // Not a sweep: read at the end of every session.
            (
                "opened from one session",
                "idx_user_sessions_open_by_opened_from",
                UserSession::Column::OpenedFrom
                    .eq(UserSessionId(Uuid::new_v4()))
                    .into_condition(),
            ),
            (
                "connection-bound sweep",
                "idx_user_sessions_open_by_node",
                connection_bound_sessions_condition(
                    UserSession::Column::NodeId.is_not_in([NodeId(Uuid::new_v4())]),
                ),
            ),
        ] {
            // The read `revoke_open_matching` runs for the sweep.
            let sql = UserSession::Entity::find()
                .filter(UserSession::Column::Ended.is_null())
                .filter(condition)
                .select_only()
                .column(UserSession::Column::Id)
                .build(DbBackend::Sqlite)
                .to_string();
            let steps = plan(sql).await;
            assert!(
                steps.iter().any(|step| step.contains(index)),
                "{name}: {steps:?}"
            );
            assert!(
                !steps
                    .iter()
                    .any(|step| step.starts_with("SCAN") && !step.contains("INDEX")),
                "{name}: {steps:?}"
            );
        }
    }

    /// m00089 must survive a crash between its two statements: on SQLite no
    /// transaction covers a migration, so a restart re-runs it with one index
    /// already present.
    #[tokio::test]
    async fn unit_open_session_index_migration_reruns_cleanly() {
        use sea_orm::ConnectionTrait;

        let db = migrated_db().await;
        db.execute_unprepared(
            "DELETE FROM seaql_migrations WHERE version = 'm00089_cove_open_session_indexes'",
        )
        .await
        .unwrap();
        db.execute_unprepared("DROP INDEX idx_user_sessions_open_by_node")
            .await
            .unwrap();
        migrate_database(&db).await.unwrap();
    }
}
