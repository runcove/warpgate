//! The one-viewer rule of a `single_websocket` target: claiming the slot for
//! a WebSocket upgrade, the 409 for a refused one, and the audit trail of a
//! viewer socket's life.

use std::time::Instant;

use poem::http::StatusCode;
use poem::{Request, Response};
use warpgate_common::{NodeId, TargetId, TargetSessionId, UserId};
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
};
use warpgate_core::cluster::alive_nodes;
use warpgate_core::logging::AuditEvent;
use warpgate_core::viewer_slots::{CancellationToken, ViewerGuard, ViewerOwner};

/// Body of the 409 a refused viewer gets.
pub const VIEWER_BUSY_BODY: &str = "A viewer is already connected to this desktop.";

/// The 409 for a viewer refused because another one holds the desktop. Not an
/// error page: the viewer's own page shows the text.
pub fn viewer_busy_response() -> Response {
    Response::builder()
        .status(StatusCode::CONFLICT)
        .content_type("text/plain; charset=utf-8")
        .body(VIEWER_BUSY_BODY)
}

/// Who a viewer socket is, for the audit trail.
struct Viewer {
    session_id: TargetSessionId,
    user_id: UserId,
    username: String,
    target_id: TargetId,
    target_name: String,
    client_ip: Option<String>,
    path: String,
}

/// A claimed viewer slot, carried with the socket from the claim to its end.
/// Dropping it frees the slot (after logging the disconnect, if the socket
/// connected), whichever way the socket ends.
pub struct ViewerLease {
    viewer: Viewer,
    started: Option<Instant>,
    reason: &'static str,
    cancel: CancellationToken,
    // Dropped last: the disconnect is logged before the slot frees.
    _guard: ViewerGuard,
}

impl ViewerLease {
    /// Fires when a later socket of the same user takes the slot over.
    pub const fn cancel(&self) -> &CancellationToken {
        &self.cancel
    }

    /// The socket is up: logs it, and starts the clock for its disconnect.
    pub fn connected(&mut self) {
        self.started = Some(Instant::now());
        AuditEvent::TargetViewerConnected {
            session_id: self.viewer.session_id.0,
            user_id: self.viewer.user_id,
            username: self.viewer.username.clone(),
            target_id: self.viewer.target_id,
            target_name: self.viewer.target_name.clone(),
            client_ip: self.viewer.client_ip.clone(),
            path: self.viewer.path.clone(),
        }
        .emit();
    }

    /// Why the socket ended; a fixed string. Left as is, a socket dropped
    /// without one is logged as `aborted`.
    pub const fn set_reason(&mut self, reason: &'static str) {
        self.reason = reason;
    }
}

impl Drop for ViewerLease {
    fn drop(&mut self) {
        let Some(started) = self.started else {
            return;
        };
        AuditEvent::TargetViewerDisconnected {
            session_id: self.viewer.session_id.0,
            user_id: self.viewer.user_id,
            username: self.viewer.username.clone(),
            target_id: self.viewer.target_id,
            target_name: self.viewer.target_name.clone(),
            client_ip: self.viewer.client_ip.clone(),
            path: self.viewer.path.clone(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            reason: self.reason,
        }
        .emit();
    }
}

/// Whether this node may hold a viewer slot: only when the live node set
/// (`None` when it could not be read) is exactly this node.
fn holds_alone(live: Option<&[NodeId]>, this_node: NodeId) -> bool {
    matches!(live, Some([only]) if *only == this_node)
}

/// Why a viewer claim did not produce a lease.
pub enum ViewerRefusal {
    /// Another user holds the desktop, or the same user's old socket did not
    /// let go in time: answer 409.
    Busy,
    /// The request names no user to key a slot on (the public bypass).
    NoUser,
    /// The live node set is not exactly this node (another node is live, this
    /// node's heartbeat is stale, or the list cannot be read), so a per-node
    /// slot could not stop a second viewer on another node: 503.
    SeveralNodes,
}

/// The body of the 503 given while several nodes are live.
pub const VIEWER_SEVERAL_NODES_BODY: &str =
    "This desktop's one-viewer limit cannot be held while several Warpgate nodes are live.";

/// The 503 for a single-viewer target while more than one node is live.
pub fn viewer_several_nodes_response() -> Response {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .content_type("text/plain; charset=utf-8")
        .body(VIEWER_SEVERAL_NODES_BODY)
}

/// Claims the viewer slot of `target_id` for this request. The slot is the
/// target's alone: the path is only logged, as it has many spellings.
/// Call it only once the request is fully admitted and registered
/// for revocation. The slot is keyed on the user's id; a same-user claim
/// takes the slot over only after the old socket has let go, and is logged as
/// a takeover.
pub async fn claim_viewer(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    session_id: TargetSessionId,
    target_id: TargetId,
    target_name: &str,
) -> Result<ViewerLease, ViewerRefusal> {
    // Only a full sign-in may take a held slot over; a ticket is a bearer
    // secret with no second factor, so a ticket session claims a free slot only.
    let (user_id, username, may_take_over) = match &ctx.auth {
        RequestAuthorization::Session(SessionAuthorization::User { user_id, username }) => {
            (*user_id, username.clone(), true)
        }
        RequestAuthorization::Session(SessionAuthorization::Ticket {
            user_id,
            username,
            ticket_id: Some(_),
            ..
        }) => (*user_id, username.clone(), false),
        _ => return Err(ViewerRefusal::NoUser),
    };

    // The slots live in this node's memory. With another node live on the same
    // database each would grant its own slot, so the limit is held only while
    // the live set is exactly this node. Anything else refuses (fail closed):
    // another node, an empty list (this node's own heartbeat is stale) or a
    // list that cannot be read.
    let live = alive_nodes(&ctx.services().db)
        .await
        .map(|nodes| nodes.into_iter().map(|node| node.id).collect::<Vec<_>>());
    if !holds_alone(live.as_deref().ok(), ctx.services().cluster.node_id) {
        return Err(ViewerRefusal::SeveralNodes);
    }
    let client_ip = ctx.trusted_client_ip(req);
    let path = req.uri().path().to_owned();
    let cancel = CancellationToken::new();

    let guard = ctx
        .services()
        .viewer_slots
        .claim(
            target_id,
            ViewerOwner {
                user_id,
                session_id,
                client_ip: client_ip.clone(),
                may_take_over,
            },
            cancel.clone(),
        )
        .await
        .map_err(|_| {
            let slots = &ctx.services().viewer_slots;
            if slots.refusal_due(user_id, target_id) {
                AuditEvent::TargetViewerRefused {
                    session_id: session_id.0,
                    user_id,
                    username: username.clone(),
                    target_id,
                    path: path.clone(),
                    client_ip: client_ip.clone(),
                    holder_user_id: slots.owner(&target_id).map(|owner| owner.user_id),
                }
                .emit();
            }
            ViewerRefusal::Busy
        })?;

    if let Some(old) = guard.taken_over() {
        AuditEvent::TargetViewerTakeover {
            old_session_id: old.session_id.0,
            new_session_id: session_id.0,
            old_client_ip: old.client_ip.clone(),
            new_client_ip: client_ip.clone(),
            user_id,
            target_id,
            path: path.clone(),
        }
        .emit();
    }

    Ok(ViewerLease {
        viewer: Viewer {
            session_id,
            user_id,
            username,
            target_id,
            target_name: target_name.to_owned(),
            client_ip,
            path,
        },
        started: None,
        reason: "aborted",
        cancel,
        _guard: guard,
    })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    /// A refused viewer gets the fixed text as a plain 409, not an error page.
    #[tokio::test]
    async fn a_refused_viewer_gets_a_plain_409() {
        let response = viewer_busy_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.content_type(), Some("text/plain; charset=utf-8"));
        assert_eq!(
            response.into_body().into_string().await.unwrap(),
            "A viewer is already connected to this desktop."
        );
    }

    /// While several nodes are live the limit is refused as a plain 503.
    #[tokio::test]
    async fn several_nodes_get_a_plain_503() {
        let response = viewer_several_nodes_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.content_type(), Some("text/plain; charset=utf-8"));
        assert_eq!(
            response.into_body().into_string().await.unwrap(),
            VIEWER_SEVERAL_NODES_BODY
        );
    }

    /// The slot is held only while the live set is exactly this node: not with
    /// another node beside it, not with only another node (this node's own
    /// heartbeat stale), not empty, not unreadable.
    #[test]
    fn only_this_node_alone_holds_a_slot() {
        let this = NodeId(Uuid::from_u128(1));
        let other = NodeId(Uuid::from_u128(2));
        assert!(holds_alone(Some(&[this]), this));
        assert!(!holds_alone(Some(&[this, other]), this));
        assert!(!holds_alone(Some(&[other]), this));
        assert!(!holds_alone(Some(&[]), this));
        assert!(!holds_alone(None, this));
    }
}
