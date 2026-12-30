use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use futures::{Future, FutureExt};
use russh::keys::{PublicKey, PublicKeyBase64};
use russh::{ChannelId, ChannelOpenFailure, MethodKind, MethodSet, Sig};
use time::OffsetDateTime;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::*;
use url::Url;
use uuid::Uuid;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, AuthState, AuthStateUserInfo, CredentialKind,
    RememberApprovalBy,
};
use warpgate_common::eventhub::{EventHub, EventSender};
use warpgate_common::helpers::logging::{WITHHELD, command_program, known_program, variant_name};
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::{
    Secret, TargetOptions, TargetSSHOptions, TargetSessionId, UserFacingReason, UserSessionId,
    WarpgateError,
};
use warpgate_common_http::ext::{construct_control_plane_url, construct_external_url};
use warpgate_core::approvals::{GateOutcome, GatedConnection};
use warpgate_core::auth::step_up::{
    AuthenticatedKey, StepUpExemption, get_pubkey_last_sso_at, is_fresh, public_key_fingerprint,
    ssh_step_up_exemption, update_pubkey_last_sso_at,
};
use warpgate_core::auth::{rate_limited_credential_type, submit_credential, unless_refused};
use warpgate_core::recordings::{
    self, ConnectionRecorder, RecordingOwner, SessionRecordings, TerminalRecorder,
    TrafficConnectionParams, TrafficRecorder,
};
use warpgate_core::target_refusals::RequestOrigin;
use warpgate_core::{
    AdmittedTarget, ApprovedTarget, AuthorizedIdentity, ConfigProvider, Services, TIMEOUT,
    TargetAuthorization, TargetSessionStart, WarpgateServerHandle, validate_ticket,
};
use warpgate_db_entities::Parameters;
use warpgate_db_entities::Parameters::SshHostKeyVerificationMode;

use self::step_up::{ExemptGrant, StepUpTracker, presented_keys_recorded};
use super::channel_registry::{Channel, ChannelRegistry, DeferredEvent};
use super::channel_writer::ChannelWriter;
use super::event_intake::EventIntake;
use super::exec_recording::is_scp_transfer;
use super::russh_handler::{
    ChannelInputs, ClientOpenReply, ServerHandlerEvent, server_open_answer,
};
use super::service_output::ServiceOutput;
use super::session_handle::SessionHandleCommand;
use crate::channel_audit::HeldInput;
use crate::connection_memory::{CONNECTION_COST, MemoryHolder, NODE_MEMORY, SMALLEST_PACKET};
use crate::server::get_allowed_auth_methods;
use crate::server::service_output::VisualConnectionChainItem;
use crate::server::target_menu::{
    MAX_MENU_INPUT, MenuEvent, ShownMenu, places_for_frames, spawn_target_menu_loop,
};
use crate::{
    ChannelOperation, ConnectionError, DirectTCPIPParams, PtyRequest, RCCommand, RCCommandReply,
    RCEvent, RCState, RemoteClient, ResolvedSshChainHost, ServerChannelId, SshClientError,
    SshRecordingMetadata, X11Request, resolve_approved_ssh_chain,
};

mod step_up;

pub const EVENT_QUEUE_CAPACITY: usize = 128;

/// What the session loop woke for.
#[allow(clippy::large_enum_variant)]
enum Woke {
    Event(Option<Event>),
    Idle,
    /// The target is gone, and the client does not take its last output.
    OutputStalled,
    StepUp,
}

/// How long a teardown waits for the channel writer's own queue to drain —
/// i.e. for `Handle::close` to have been *sent* — before giving up on it, and
/// how long a reading client then gets to receive what was sent.
const DISCONNECT_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a client may take nothing of what its target sent before the
/// connection to it ended. The wait starts anew with everything the client
/// takes, so one that reads slowly gets all of it.
const OUTPUT_STALL_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 60 });
/// How long the session's last message gets ahead of the connection-level
/// disconnect. A client that reads both in one batch acts on the disconnect
/// and exits without printing the message.
const DISCONNECT_NOTICE_GAP: Duration = Duration::from_secs(1);

/// The extended data type that carries stderr (RFC 4254, 5.2).
const SSH_EXTENDED_DATA_STDERR: u32 = 1;
/// How long the client has to answer a channel open requested by the target.
/// Output deferred on an unanswered open keeps outbound slots from the other
/// channels
const SERVER_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(60);
/// Channel opens that may be unanswered at once, counted separately for each
/// direction. More are refused. Until the target is connected, every channel
/// the client has opened counts as pending, a confirmed one too: session
/// channels are confirmed before the target has seen them, and nothing else
/// bounds them, since the menu and the approval wait can last as long as the
/// client keeps them busy
const MAX_PENDING_CHANNEL_OPENS: usize = 64;

#[allow(clippy::large_enum_variant)]
enum TargetSelection {
    None,
    Menu,
    NotFound(String),
    PendingApproval(TargetAuthorization<TargetSSHOptions>),
    /// Held at the administrator gate: the authorization is riding on the
    /// spawned wait, which reports back as [`Event::AdminApprovalResolved`].
    /// Being a selection state is what makes the claim exclusive — a re-entry
    /// finds this instead of [`Self::PendingApproval`] and cannot start a
    /// duplicate wait, the same way [`Self::Connected`] cannot re-dial.
    AwaitingApproval,
    /// Carries the capability minted for the target session, so being in this
    /// state means every pre-dial gate ran for exactly the host to be dialed.
    Found(AdmittedTarget<TargetSSHOptions>),
    Connected,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Event {
    Command(SessionHandleCommand),
    ServerHandler(ServerHandlerEvent),
    ConsoleInput(Bytes),
    ServiceOutput(Bytes),
    Client(RCEvent),
    MenuRedraw(u16, u16),
    Menu(MenuEvent),
    /// The target answered a channel open the client asked for
    ClientChannelOpenResult(Uuid, Result<(), SshClientError>),
    /// The client answered a channel open the target asked for
    ServerChannelOpenResult(Uuid, Result<ServerChannelId, russh::Error>),
    AdminApprovalPending,
    AdminApprovalResolved {
        approved: Option<ApprovedTarget<TargetSSHOptions>>,
    },
}

/// State of an in-flight auto-continue web-approval wait, carried across
/// keyboard-interactive rounds.
///
/// `waits_used` is deliberately **not** here: this struct is dropped on every
/// terminal return, so a counter living here would reset and the cap could
/// never fire. It lives on [`ServerSession`] instead.
struct WebApprovalWait {
    /// Early-wake signal for this state id. `Option` so a `Closed` receiver can
    /// be dropped — a `select!` on a permanently-closed receiver returns
    /// instantly and would spin rounds at client RTT.
    receiver: Option<broadcast::Receiver<AuthResult>>,
    /// Identifies the auth state this wait is bound to. `AuthState` carries no
    /// id of its own at v0.28.6, so the wait is keyed on the security key the
    /// state generates for itself — freshly random per state, and the very
    /// string the user is asked to match in the browser. A round whose current
    /// state shows a different key discards the wait, so one principal's
    /// approval can never wake another principal's session.
    identification_string: String,
    /// Budget expiry, set lazily at the first zero-prompt round so that time
    /// spent typing an OTP does not eat the SSO budget.
    deadline: Option<Instant>,
    round: u8,
    /// Single source of truth for whether the approval URL has been emitted.
    url_shown: bool,
    /// Set on the round that delivered the not-confirmed message; the next
    /// round rejects.
    farewell: bool,
}

struct PendingKeyboardInteractiveAuth {
    otp_prompt_sent: bool,
    web_approval_wait: Option<WebApprovalWait>,
}

impl PendingKeyboardInteractiveAuth {
    const fn fresh() -> Self {
        Self {
            otp_prompt_sent: false,
            web_approval_wait: None,
        }
    }
}

/// How many browser-approval waits one TCP connection may start.
///
/// This is the **only** bound on a keyboard-interactive web-approval round —
/// both the auto-continue path (where a wait is a live broadcast subscription)
/// and the manual Press-Enter path (where the wait is the human) are charged
/// against it. There is deliberately no second, per-round counter: one lived on
/// `PendingKeyboardInteractiveAuth`, which is dropped by every terminal return,
/// so it reset whenever it mattered.
///
/// This is the server-owned bound. The client's `number_of_password_prompts` is
/// not a control we own, and russh's `max_auth_attempts` is a dead field —
/// declared and defaulted, but nothing in the crate enforces it.
const MAX_WEB_AUTH_WAITS: u8 = 3;

/// Charge one wait against the per-connection budget, returning the new count
/// and whether the cap has been exceeded.
///
/// Increment-before-compare is deliberate: it permits exactly
/// [`MAX_WEB_AUTH_WAITS`] waits and rejects at the start of the next one. The
/// add saturates because post-cap attempts keep incrementing before they are
/// rejected, and a wrapping `u8` would silently hand the client a fresh budget.
const fn bump_waits(used: u8) -> (u8, bool) {
    let used = used.saturating_add(1);
    (used, used > MAX_WEB_AUTH_WAITS)
}

/// Whether a round entering with these inputs is going to create a wait, and so
/// must charge one against the per-connection budget.
///
/// Two of the four blocks of [`ServerSession::web_approval_round_auto`] create a
/// wait: the TOTP-outstanding block and the new-wait block. The cap counts waits
/// regardless of which block created them, so a TOTP-plus-web user cannot get an
/// uncharged wait and repeated TOTP-outstanding rounds cannot re-subscribe for
/// free. The farewell block rejects and the poll block reuses the carried wait,
/// so neither charges — the budget bounds waits, not rounds.
fn round_creates_wait(
    pending_wait: Option<&WebApprovalWait>,
    identification_string: &str,
    totp_outstanding: bool,
) -> bool {
    if pending_wait.is_some_and(|wait| wait.farewell) {
        return false;
    }
    if totp_outstanding {
        return true;
    }
    // Rounds 2..N reuse the carried wait; anything else starts a new one,
    // including the discard of a wait bound to a different principal.
    pending_wait.is_none_or(|wait| wait.identification_string != identification_string)
}

/// Keep a carried wait only if it is bound to the auth state this round is
/// evaluating; otherwise discard it so a new wait starts at round 1.
///
/// The discard drops the whole wait, receiver included. Nothing about the
/// per-connection wait count is reachable from here, which is what makes the
/// count inherited rather than reset by a mid-connection username switch.
fn wait_for_state(
    wait: Option<WebApprovalWait>,
    identification_string: &str,
) -> Option<WebApprovalWait> {
    wait.filter(|wait| wait.identification_string == identification_string)
}

/// Consume the previous round's pending state and produce this round's, moving
/// the web-approval wait — and therefore its live broadcast receiver — forward.
///
/// The previous struct is consumed by value here rather than by a closure that
/// only borrows what it needs, which is what makes the receiver actually
/// survive: dropped, it leaves zero subscribers at the moment `complete()`
/// sends, and the approval is only noticed at the next poll tick.
fn carry_forward(previous: PendingKeyboardInteractiveAuth) -> PendingKeyboardInteractiveAuth {
    PendingKeyboardInteractiveAuth {
        otp_prompt_sent: false,
        web_approval_wait: previous.web_approval_wait,
    }
}

enum ProbeState {
    /// New session
    NoAttempt,
    /// Charged with suspicious probing
    Probe {
        username: String,
        method: &'static str,
    },
    /// Vindicated by a successful auth or guilty as charged with a failed login
    Settled,
}

struct CachedSuccessfulTicketAuth {
    ticket: Secret<String>,
    user_info: AuthStateUserInfo,
}

#[derive(Debug, Hash, PartialEq, Eq, Clone)]
pub enum TrafficRecorderKey {
    Tcp(String, u32),
    Socket(String),
}

pub struct ServerSession {
    pub id: UserSessionId,
    user_info: Option<AuthStateUserInfo>,
    /// The sealed account-wide proof from the completed [`AuthState`], for the
    /// menu's re-authorization on selection. Deliberately absent for ticket
    /// sessions: a ticket binds one target and grants no account-wide
    /// authorization, so a ticket session reaching the menu fails closed.
    authorized_identity: Option<AuthorizedIdentity>,
    /// `"user"` or `"ticket"`, sent to the target as
    /// `WARPGATE_AUTHENTICATION_TYPE`.
    authentication_type: Option<&'static str>,
    /// The admitted target's own `env`, kept when the target session is
    /// stamped: [`Self::target`] moves on to `Connected` once dialled, so it
    /// cannot be read back from there when a channel asks for a shell or exec.
    target_env: Option<HashMap<String, String>>,
    session_handle: Option<russh::server::Handle>,
    channels: ChannelRegistry,
    /// The client's input waiting on each channel's budget, ended when the
    /// target closes the channel.
    channel_inputs: ChannelInputs,
    /// Client-side events for channel ids no registered channel carries yet.
    /// They can only refer to a server-initiated open whose
    /// [`Event::ServerChannelOpenResult`] hasn't been processed — until it is,
    /// the client id (and thus the owning channel) is unknown, so unlike
    /// target-side events they can't be held on the channel itself.
    deferred_server_events: Vec<ServerHandlerEvent>,
    rc_tx: UnboundedSender<(RCCommand, Option<RCCommandReply>)>,
    rc_abort_tx: UnboundedSender<()>,
    rc_state: RCState,
    remote_address: SocketAddr,
    services: Services,
    server_handle: Arc<Mutex<WarpgateServerHandle>>,
    target: TargetSelection,
    /// The menu to choose a target from. It lasts as long as a terminal shows
    /// it, and no longer than the session.
    menu: Option<ShownMenu>,
    menu_frames: Arc<Semaphore>,
    target_session: TargetSessionState,
    hub: EventHub<Event>,
    event_sender: EventSender<Event>,
    intake: EventIntake<Event>,
    service_output: ServiceOutput,
    channel_writer: ChannelWriter,
    /// Cached auth state together with the target name it was created for. The
    /// state's `target_name` is fixed at construction and scopes web approvals,
    /// so it can only be reused for that same target.
    auth_state: Option<(Arc<Mutex<AuthState>>, String)>,
    /// A disconnect event used for the approval waiter
    disconnect_token: CancellationToken,
    /// How long this connection's key sign-in stays good for
    step_up: StepUpTracker,
    /// The reason sent to the client in the SSH disconnect message
    disconnect_description: String,
    keyboard_interactive_state: Option<PendingKeyboardInteractiveAuth>,
    cached_successful_ticket_auth: Option<CachedSuccessfulTicketAuth>,
    allowed_auth_methods: MethodSet,
    host_key_trust_prompt_active: Arc<AtomicBool>,
    /// The user signed in had no room for the connection: it is closed as soon
    /// as the client can be told why.
    no_room: bool,
    /// Set once the session is closed for its recording (it failed, or could not
    /// start, and unrecorded sessions are refused). From then on no client data
    /// reaches the target and no target output reaches the client, whatever is
    /// still queued ahead of the disconnect.
    recording_refused: bool,
    /// Track the state of a client snooping around pre-auth
    probe: ProbeState,
    /// `probe` as it was before the latest attempt, for
    /// [`Self::forget_refused_probe`]
    probe_before_attempt: ProbeState,
    pre_auth: PreAuth,
    /// The russh task, which owns the client socket. Dropping the handle
    /// closes the connection. Without it the connection would last until
    /// russh's inactivity timer. `None` once teardown has taken it
    protocol_task: Option<AbortOnDropHandle<Result<()>>>,
    /// Browser-approval waits started on this connection, on either the
    /// auto-continue or the manual Press-Enter path.
    ///
    /// This lives here, not on `PendingKeyboardInteractiveAuth`, because that
    /// struct is re-stored only on the `Auth::Partial` path and dropped by every
    /// terminal return — a counter there would reset on the next
    /// keyboard-interactive attempt and the cap could never fire. `ServerSession`
    /// is constructed once per accepted TCP stream and dies with the connection,
    /// so the count survives `self.auth_state = None`, every terminal reject, and
    /// any number of fresh `USERAUTH_REQUEST`s.
    web_auth_waits_used: u8,
    /// The auth state (by its security key) whose user has been told that the
    /// browser approval did not count; its login is refused from then on.
    uncounted_approval_told: Option<String>,
}

async fn sleep_or_never(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending().await,
    }
}

fn session_debug_tag(id: &UserSessionId, remote_address: &SocketAddr) -> String {
    format!("[{id} - {remote_address}]")
}

/// Whether a client-sent environment variable falls in the namespace Warpgate
/// itself sets on the target (`WARPGATE_USERNAME`,
/// `WARPGATE_AUTHENTICATION_TYPE`).
///
/// Such requests are dropped. With OpenSSH, Warpgate's own value is sent later
/// and wins anyway, but a target that trusts these variables must never see a
/// value the client chose, for instance on a channel Warpgate sends none for.
fn is_reserved_env_name(name: &str) -> bool {
    name.starts_with("WARPGATE_")
}

fn shell_recording_metadata(server_channel_id: ServerChannelId) -> SshRecordingMetadata {
    SshRecordingMetadata::Shell {
        // HACK russh ChannelId is opaque except via Display
        channel: server_channel_id.0.to_string().parse().unwrap_or_default(),
    }
}

fn format_web_auth_instructions(login_url: Option<Url>, identification_string: &str) -> String {
    let spaced_key = identification_string
        .chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let url_line = login_url.map_or_default(|u| format!("{u}\n"));
    format!(
        "-----------------------------------------------------------------------\n\
         Please verify the SSH authentication request in your browser.\n\
         {url_line}\n\
         Make sure you're seeing this security key: {spaced_key}\n\
         -----------------------------------------------------------------------\n"
    )
}

const fn reject_with_allowed_auth_methods(allowed_auth_methods: MethodSet) -> russh::server::Auth {
    russh::server::Auth::Reject {
        proceed_with_methods: Some(allowed_auth_methods),
        partial_success: false,
    }
}

pub(super) type TrafficRecording = (
    TrafficRecorderKey,
    SshRecordingMetadata,
    TrafficConnectionParams,
);

/// The SSO time a `WebUserApproval` in `valid_credentials` vouches for, if it
/// is evidence that *this* attempt just completed a step-up SSO handshake:
/// `Some(stamp)` is that time, `None` means it proves nothing.
///
/// Two consumers, one question. The freshness gate skips its `last_sso_at` read
/// when the answer is `Some`, and the accept path stamps the key with exactly
/// that time (never the time of the approval) and only when it is `Some`.
///
/// The stamp is the approving web session's own SSO stamp. It counts only
/// within `interval`: the approve route does not itself demand a recent SSO,
/// so a week-old password session can approve a login, but it must not vouch
/// for a key. An approval from a session with no stamp, or from another user's,
/// carries `None` and proves nothing either.
///
/// An approval injected by the web-approval grace-period bypass answers `None`.
/// It was granted for an earlier attempt - possibly a different session
/// entirely - so counting it would both let the gate through without an SSO
/// handshake and re-stamp the clock, and chained reconnects inside the grace
/// window would slide the step-up window forward forever. A user whose
/// `credential_policy.ssh` legitimately lists `WebUserApproval` reaches exactly
/// that combination, because a policy-raised `Need` is bypassable by design.
fn web_approval_step_up_stamp(
    approval_present: bool,
    approval_was_bypassed: bool,
    approver_sso_at: Option<OffsetDateTime>,
    interval: Duration,
    now: OffsetDateTime,
) -> Option<OffsetDateTime> {
    if !approval_present || approval_was_bypassed {
        return None;
    }
    approver_sso_at.filter(|at| is_fresh(Some(*at), interval, now))
}

/// How long one auto-continue round waits before handing a packet back to the
/// client.
///
/// A server→client packet has to cross the wire well inside the client's
/// read deadline — an `ServerAliveInterval 30` × `ServerAliveCountMax 3` client
/// gives a 90 s ceiling — and russh cannot emit anything while an auth handler
/// future is pending. Keeping each wait short is also what bounds how long the
/// session's serialized event loop is held, so `Close` and `Disconnect` are
/// serviced within one round.
const WEB_AUTH_POLL_CADENCE: Duration = Duration::from_secs(10);

/// How the user answered the host-key trust prompt. Only the exact single byte
/// `y` trusts the key and only `n` refuses it; anything else (a longer paste, a
/// stray key, an empty packet) leaves the prompt waiting, so the key is never
/// trusted by accident.
fn host_key_prompt_answer(data: &[u8]) -> Option<bool> {
    match data {
        b"y" => Some(true),
        b"n" => Some(false),
        _ => None,
    }
}

/// Whether PTY input must be kept from the target because it belongs to the
/// host-key trust prompt. This has to be read *before* the input is published
/// as a console event: the prompt task clears the flag when it sees the
/// answer, so a read after publishing can see "no prompt" and forward the
/// answer that just resolved it into the target's shell.
fn host_key_prompt_consumes_input(has_pty: bool, prompt_active: &AtomicBool) -> bool {
    has_pty && prompt_active.load(Ordering::SeqCst)
}

/// Text shown when the browser approval never arrived within the budget. It has
/// to travel in a final zero-prompt `Auth::Partial`, because `Auth::Reject`
/// carries no message field.
const WEB_AUTH_NOT_CONFIRMED_MESSAGE: &str =
    "\n[!] Browser authentication was not confirmed, please try again.\n";

/// Text shown when the browser approval came, but its sign-in does not count for
/// the SSH step-up. Delivered like [`WEB_AUTH_NOT_CONFIRMED_MESSAGE`].
const WEB_AUTH_DID_NOT_COUNT_MESSAGE: &str = "\n[!] The approval came from a browser session without a recent single sign-on, so it doesn't count for SSH.\n    Sign in again in the browser with single sign-on, then connect again.\n";

/// Whether a web-approval round has produced the whole `Auth` reply itself, or
/// whether the caller should keep assembling one.
enum WebApprovalRoundOutcome {
    Continue,
    Return(russh::server::Auth),
}

/// What an auto-continue web-approval round should do next.
#[derive(Debug, PartialEq, Eq)]
enum WebAuthStep {
    Accept,
    PollAgain { include_url: bool },
    Reject { message: Option<String> },
}

/// The whole decision of an auto-continue round, as a pure function.
///
/// It takes the **verdict** that `try_auth_lazy` just returned, never a raw
/// wake event: being woken is not evidence of approval, since the completion
/// signal fires on a browser *rejection* as well. Only an explicit `Accepted`
/// can accept.
///
/// It takes `url_shown` rather than a round number so that URL emission has
/// exactly one source of truth, and it deliberately takes no wait counter — the
/// per-connection wait cap is enforced on the wait-creation path, before this
/// function is reached.
fn next_web_auth_step(
    now: Instant,
    deadline: Option<Instant>,
    url_shown: bool,
    verdict: &AuthResult,
) -> WebAuthStep {
    match verdict {
        // Wins even over an expired budget: by now `_auth_accept`, `complete()`
        // and the `last_sso_at` stamp have already run, so rejecting on a stale
        // deadline would discard a completed authentication.
        AuthResult::Accepted { .. } => WebAuthStep::Accept,
        AuthResult::Rejected => WebAuthStep::Reject { message: None },
        AuthResult::Need(_) => {
            if deadline.is_some_and(|deadline| now >= deadline) {
                WebAuthStep::Reject {
                    message: Some(WEB_AUTH_NOT_CONFIRMED_MESSAGE.to_owned()),
                }
            } else {
                WebAuthStep::PollAgain {
                    include_url: !url_shown,
                }
            }
        }
    }
}

struct PendingDirectOpen {
    channel: ServerChannelId,
    operation: ChannelOperation,
    recording: TrafficRecording,
    open_handle: ClientOpenReply,
}

/// Recordings are keyed on the target session id. It does not exist while the
/// target menu is open or an approval is pending. Requests that need it wait
/// in `Awaiting` until `stamp_approved_target`
enum TargetSessionState {
    Awaiting {
        /// Terminal recordings for the menu's shell and for shell/exec
        /// requests made while an approval is pending
        recordings: Vec<(Uuid, SshRecordingMetadata)>,
        /// Port-forward opens. They stay unanswered, so the client cannot
        /// send data that would go unrecorded. Dropping a handle rejects its
        /// open
        direct_opens: Vec<PendingDirectOpen>,
    },
    Stamped(StampedTargetSession),
}

struct StampedTargetSession {
    id: TargetSessionId,
    /// Channels open at the same time to the same destination share a
    /// recording. Each channel's `ConnectionRecorder` holds it, so it ends
    /// when the last of them closes
    traffic_recorders: HashMap<TrafficRecorderKey, Weak<TrafficRecorder>>,
}

impl StampedTargetSession {
    /// `None` when recording is disabled
    async fn record_connection(
        &mut self,
        recordings: &SessionRecordings,
        owner: &RecordingOwner,
        (key, metadata, params): TrafficRecording,
    ) -> Result<Option<ConnectionRecorder>> {
        let required = recordings.refuses_unrecorded_sessions();
        let recorder =
            if let Some(recorder) = self.traffic_recorders.get(&key).and_then(Weak::upgrade) {
                recorder
            } else {
                // A failure to start is already reported; unrecorded sessions
                // are refused or go on unrecorded.
                let recorder = match recordings.start_for(owner, &self.id, metadata).await {
                    Ok(Some(recorder)) => recorder,
                    Ok(None) => return Ok(None),
                    Err(_) if !required => return Ok(None),
                    Err(_) => return Err(WarpgateError::SessionNotRecorded.into()),
                };
                let recorder = Arc::new(recorder);
                self.traffic_recorders
                    .retain(|_, recorder| recorder.strong_count() > 0);
                self.traffic_recorders
                    .insert(key, Arc::downgrade(&recorder));
                recorder
            };
        let mut connection = recorder.connection(params);
        // When required, the setup record reaches the file before the forward
        // opens, so a recording that cannot be written refuses it.
        let written = async {
            connection.write_connection_setup().await?;
            if required {
                connection.flush().await?;
            }
            anyhow::Ok(())
        }
        .await;
        if let Err(error) = written {
            if connection.write_failed(&error) {
                return Err(error);
            }
            return Ok(None);
        }
        Ok(Some(connection))
    }
}

impl std::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", session_debug_tag(&self.id, &self.remote_address))
    }
}

impl ServerSession {
    pub async fn start(
        remote_address: SocketAddr,
        services: &Services,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        session_handle_rx: UnboundedReceiver<SessionHandleCommand>,
        handler_event_rx: UnboundedReceiver<ServerHandlerEvent>,
        channel_inputs: ChannelInputs,
        protocol_task: AbortOnDropHandle<Result<()>>,
        pre_auth: PreAuth,
    ) -> Result<impl Future<Output = Result<()>> + use<>> {
        let id = server_handle.lock().await.user_session_id();

        // The span goes on the futures, not on the thread: an `enter()` guard
        // held across the awaits below stayed entered on whichever worker
        // thread the setup last ran on, and that thread's later log lines,
        // from other connections, carried this session's span.
        let span_ = info_span!("SSH", session=%id);
        let session = Self::start_in_span(
            id,
            remote_address,
            services,
            server_handle,
            session_handle_rx,
            handler_event_rx,
            channel_inputs,
            protocol_task,
            pre_auth,
        )
        .instrument(span_.clone())
        .await?;
        Ok(session.instrument(span_))
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_in_span(
        id: UserSessionId,
        remote_address: SocketAddr,
        services: &Services,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        mut session_handle_rx: UnboundedReceiver<SessionHandleCommand>,
        mut handler_event_rx: UnboundedReceiver<ServerHandlerEvent>,
        channel_inputs: ChannelInputs,
        protocol_task: AbortOnDropHandle<Result<()>>,
        pre_auth: PreAuth,
    ) -> Result<impl Future<Output = Result<()>> + use<>> {
        let mut rc_handles =
            RemoteClient::create_with(id, services.clone(), channel_inputs.memory())?;

        let (hub, event_sender) = EventHub::setup(EVENT_QUEUE_CAPACITY);
        let control_events = hub
            .subscribe(|e| !matches!(e, Event::ConsoleInput(_) | Event::Client(_)))
            .await;
        let target_events = hub.subscribe(|e| matches!(e, Event::Client(_))).await;
        let channel_writer = ChannelWriter::new();
        let intake = EventIntake::new(control_events, target_events, channel_writer.data_slots());

        let mut this = Self {
            id,
            user_info: None,
            authorized_identity: None,
            authentication_type: None,
            target_env: None,
            session_handle: None,
            channels: ChannelRegistry::new(),
            channel_inputs,
            deferred_server_events: vec![],
            rc_tx: rc_handles.command_tx.clone(),
            rc_abort_tx: rc_handles.abort_tx,
            rc_state: RCState::NotInitialized,
            remote_address,
            services: services.clone(),
            server_handle,
            target: TargetSelection::None,
            menu: None,
            menu_frames: places_for_frames(),
            target_session: TargetSessionState::Awaiting {
                recordings: vec![],
                direct_opens: vec![],
            },
            hub,
            event_sender: event_sender.clone(),
            intake,
            service_output: ServiceOutput::new(),
            channel_writer,
            auth_state: None,
            disconnect_token: CancellationToken::new(),
            step_up: StepUpTracker::default(),
            disconnect_description: String::new(),
            keyboard_interactive_state: None,
            cached_successful_ticket_auth: None,
            allowed_auth_methods: get_allowed_auth_methods(services).await?,
            host_key_trust_prompt_active: Arc::new(AtomicBool::new(false)),
            no_room: false,
            recording_refused: false,
            probe: ProbeState::NoAttempt,
            probe_before_attempt: ProbeState::NoAttempt,
            pre_auth,
            web_auth_waits_used: 0,
            uncounted_approval_told: None,
            protocol_task: Some(protocol_task),
        };

        let mut so_rx = this.service_output.subscribe();
        let so_sender = event_sender.clone();
        tokio::spawn(async move {
            loop {
                match so_rx.recv().await {
                    Ok(data) => {
                        if so_sender
                            .send_once(Event::ServiceOutput(data))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                    Err(_) => (),
                }
            }
        });

        let name = format!("SSH {id} session control");
        tokio::task::Builder::new().name(&name).spawn({
            let sender = event_sender.clone();
            let disconnect_token = this.disconnect_token.clone();
            async move {
                while let Some(command) = session_handle_rx.recv().await {
                    if matches!(command, SessionHandleCommand::Close) {
                        disconnect_token.cancel();
                    }
                    if sender.send_once(Event::Command(command)).await.is_err() {
                        break;
                    }
                }
                disconnect_token.cancel();
            }
        })?;

        let name = format!("SSH {id} client events");
        tokio::task::Builder::new().name(&name).spawn({
            let sender = event_sender.clone();
            async move {
                while let Some(e) = rc_handles.event_rx.recv().await {
                    if sender.send_once(Event::Client(e)).await.is_err() {
                        break;
                    }
                }
            }
        })?;

        let name = format!("SSH {id} server handler events");
        tokio::task::Builder::new().name(&name).spawn({
            let sender: EventSender<Event> = event_sender.clone();
            let disconnect_token = this.disconnect_token.clone();
            async move {
                while let Some(e) = handler_event_rx.recv().await {
                    if matches!(e, ServerHandlerEvent::Disconnect) {
                        disconnect_token.cancel();
                    }
                    if sender.send_once(Event::ServerHandler(e)).await.is_err() {
                        break;
                    }
                }
                disconnect_token.cancel();
            }
        })?;

        let inactivity_timeout = services.config.lock().await.store.ssh.inactivity_timeout;

        let memory = this.channel_inputs.memory();
        Ok(async move {
            // One wait for the whole session: events must not start it anew.
            let output_stalled = memory.progress.stalled(OUTPUT_STALL_LIMIT);
            tokio::pin!(output_stalled);
            let mut idle_since = Instant::now();
            let result = loop {
                // Looked at before waiting: a client or target that always has
                // an event ready must not put the check off.
                let step_up_wait = this.step_up.recheck_in();
                if step_up_wait == Some(Duration::ZERO) {
                    if this.enforce_step_up_window().await {
                        break Ok(());
                    }
                    continue;
                }
                let inactivity_timeout = if matches!(this.target, TargetSelection::AwaitingApproval)
                {
                    // Session waiting for approval will produce no events either way
                    // and we don't want to kill it
                    None
                } else {
                    Some(inactivity_timeout)
                };
                // The idle deadline is the last real event + timeout, so a
                // step-up check never restarts it.
                let idle_wait =
                    inactivity_timeout.map(|timeout| timeout.saturating_sub(idle_since.elapsed()));
                let next_event_fut = this.intake.next();
                let woke = tokio::select! {
                    biased;
                    // First, so that a client that always has an event ready does
                    // not put it off.
                    () = &mut output_stalled => Woke::OutputStalled,
                    event = next_event_fut => Woke::Event(event),
                    () = sleep_or_never(step_up_wait) => Woke::StepUp,
                    () = sleep_or_never(idle_wait) => Woke::Idle,
                };
                match woke {
                    Woke::Event(Some(event)) => {
                        let handled = this.handle_event(event).await;
                        idle_since = Instant::now();
                        if let Err(error) = handled {
                            break Err(error);
                        }
                    }
                    Woke::Event(None) => break Ok(()),
                    // The top of the loop looks at it.
                    Woke::StepUp => {}
                    Woke::OutputStalled => {
                        info!(
                            "Closing the session: the target is gone and the client does not take its last output"
                        );
                        this.request_disconnect();
                        this.disconnect_server().await;
                        break Ok(());
                    }
                    Woke::Idle => {
                        info!("Closing the session due to inactivity");
                        let _ = this.emit_service_message("Closing the session due to inactivity");
                        this.request_disconnect();
                        this.disconnect_server().await;
                        break Ok(());
                    }
                }
            };
            debug!("No more events");
            result?;
            Ok::<_, anyhow::Error>(())
        })
    }

    /// Based on the global params (#1957)
    fn supported_credential_kinds(&self) -> Vec<CredentialKind> {
        let mut kinds = vec![];
        if self.allowed_auth_methods.contains(&MethodKind::Password) {
            kinds.push(CredentialKind::Password);
        }
        if self.allowed_auth_methods.contains(&MethodKind::PublicKey) {
            kinds.push(CredentialKind::PublicKey);
        }
        if self
            .allowed_auth_methods
            .contains(&MethodKind::KeyboardInteractive)
        {
            kinds.push(CredentialKind::Totp);
            kinds.push(CredentialKind::WebUserApproval);
        }
        kinds
    }

    /// `rate_limit_credential_type` is forwarded to `Services::create_auth_state`
    /// so an unknown username is recorded as a failed attempt for IP blocking —
    /// `None` for benign contexts (public-key offers) that must not be counted.
    async fn get_auth_state(
        &mut self,
        username: &str,
        target_name: &str,
        rate_limit_credential_type: Option<&str>,
    ) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
        // The cached state may only be reused for the account the username
        // stands for now *and* the same target: its `target_name` scopes web
        // approvals, so switching targets on one connection must not carry over
        // the previous target's approval.
        if let Some((state, cached_target)) = &self.auth_state
            && cached_target == target_name
            && let Some(user) = self.services.config_provider.resolve_user(username).await?
            && AuthStateUserInfo::from(&user) == *state.lock().await.user_info()
        {
            // A new state is vetted at creation. A reused state is vetted again,
            // because the block or lock may be newer than the state
            self.services
                .login_protection
                .ensure_account_allowed(Some(self.remote_address.ip()), user.id)
                .await?;
            return Ok(state.clone());
        }

        let state = self
            .services
            .create_auth_state(
                &self.id,
                username,
                crate::PROTOCOL_NAME,
                target_name,
                &self.supported_credential_kinds(),
                Some(self.remote_address.ip()),
                rate_limit_credential_type,
            )
            .await?;
        self.step_up.authenticated_pubkeys.clear();
        self.auth_state = Some((state.clone(), target_name.to_string()));
        Ok(state)
    }

    async fn record_failed_login_attempt(&mut self, username: &str, credential_type: &str) {
        self.probe = ProbeState::Settled;
        self.services
            .login_protection
            .note_failed_login(
                self.remote_address.ip(),
                username,
                crate::PROTOCOL_NAME,
                credential_type,
            )
            .await;
    }

    fn note_probe(&mut self, selector: &AuthSelector, method: &'static str) {
        if let AuthSelector::User { username, .. } = selector
            && !matches!(self.probe, ProbeState::Settled)
        {
            self.probe_before_attempt = std::mem::replace(
                &mut self.probe,
                ProbeState::Probe {
                    username: username.clone(),
                    method,
                },
            );
        }
    }

    /// Login protection refused the latest attempt: the address is blocked or
    /// the user is locked, so no guess was checked and the attempt is not
    /// charged. What an earlier attempt is charged with stays, and a later one
    /// can still be charged.
    fn forget_refused_probe(&mut self) {
        if !matches!(self.probe, ProbeState::Settled) {
            self.probe = std::mem::replace(&mut self.probe_before_attempt, ProbeState::NoAttempt);
        }
    }

    /// The failed login that a session which only probed counts as
    fn take_failed_probe(&mut self) -> Option<(String, &'static str)> {
        if self.user_info.is_some() || self.pre_auth.evicted() {
            return None;
        }
        match std::mem::replace(&mut self.probe, ProbeState::Settled) {
            ProbeState::Probe { username, method } => Some((username, method)),
            ProbeState::NoAttempt | ProbeState::Settled => None,
        }
    }

    pub fn make_logging_span(&self) -> tracing::Span {
        let client_ip = self.remote_address.ip().to_string();
        if let Some(user_info) = &self.user_info {
            info_span!("SSH", session=%self.id, session_username=%user_info.username, %client_ip)
        } else {
            info_span!("SSH", session=%self.id, %client_ip)
        }
    }

    fn map_channel(&self, ch: ServerChannelId) -> Result<Uuid, WarpgateError> {
        self.channels
            .uuid_for(ch)
            .ok_or(WarpgateError::InconsistentState(
                "Tried to map unknown channel ID".into(),
            ))
    }

    fn map_channel_reverse(&self, ch: &Uuid) -> Result<ServerChannelId> {
        self.channels
            .get(ch)
            .and_then(Channel::server_id)
            .ok_or_else(|| anyhow::anyhow!("Channel not known"))
    }

    /// The client-facing handle and channel id a target-side channel writes
    /// to. `None` once the client session is gone — everything queued for it
    /// is dropped, so callers just skip the write.
    fn client_channel(&self, channel: &Uuid) -> Result<Option<(russh::server::Handle, ChannelId)>> {
        let server_channel_id = self.map_channel_reverse(channel)?;
        Ok(self
            .session_handle
            .clone()
            .map(|handle| (handle, server_channel_id.0)))
    }

    fn release_held_eof(
        &mut self,
        channel: &Uuid,
        handle: &russh::server::Handle,
        id: ChannelId,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        if self
            .channels
            .get_mut(channel)
            .is_some_and(Channel::release_eof)
        {
            self.channel_writer.eof(handle.clone(), id, slot)?;
        }
        Ok(())
    }

    /// The slot of an exit status or signal, for itself or, if the channel's end
    /// of output is held back until then, for that one, written after it.
    fn split_slot(
        &self,
        channel: &Uuid,
        slot: Option<OwnedSemaphorePermit>,
    ) -> (Option<OwnedSemaphorePermit>, Option<OwnedSemaphorePermit>) {
        if self.channels.get(channel).is_some_and(Channel::holds_eof) {
            (None, slot)
        } else {
            (slot, None)
        }
    }

    /// Opens a server->client channel in the background and delivers the
    /// resulting channel id back into the event loop as an event. Awaiting
    /// the client's confirmation inline would deadlock: the russh session
    /// loop might itself be blocked on a handler event that this event loop
    /// hasn't gotten to yet (#1459). The registry entry created here is what
    /// holds the channel's target-side events back until the open resolves.
    fn open_server_channel_in_background(
        &mut self,
        id: Uuid,
        open: impl Future<Output = Result<russh::Channel<russh::server::Msg>, russh::Error>>
        + Send
        + 'static,
    ) {
        if self.channels.pending_server_opens() >= MAX_PENDING_CHANNEL_OPENS {
            warn!(channel=%id, "Too many channel opens awaiting the client, refusing");
            let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
            return;
        }
        // The channel counts from now, not from its first input.
        let Some(place) = self.channel_inputs.reserve() else {
            debug!(channel=%id, "Refusing the target's open: no place left for the channel");
            let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
            return;
        };
        self.channels.begin_server_open(id);
        let sender = self.event_sender.clone();
        let inputs = self.channel_inputs.clone();
        tokio::spawn(async move {
            let opened = server_open_answer(
                place,
                open,
                russh::Channel::<russh::server::Msg>::id,
                SERVER_CHANNEL_OPEN_TIMEOUT,
            )
            .await;
            let result = match opened {
                Ok(channel) if channel.max_packet_size() < SMALLEST_PACKET => {
                    debug!(channel=%id, "Refusing the target's open: the client takes only tiny packets on it");
                    inputs.target_closed(u32::from(channel.id()));
                    let _ = channel.close().await;
                    Err(russh::Error::ChannelOpenFailure(
                        ChannelOpenFailure::ConnectFailed,
                    ))
                }
                opened => opened.map(|channel| ServerChannelId(channel.id())),
            };
            let _ = sender
                .send_once(Event::ServerChannelOpenResult(id, result))
                .await;
        });
    }

    /// Opens a target-initiated port forward to the client. The forward is
    /// refused if its traffic cannot be recorded
    async fn open_forwarded_channel(
        &mut self,
        id: Uuid,
        recording: TrafficRecording,
        open: impl Future<Output = Result<russh::Channel<russh::server::Msg>, russh::Error>>
        + Send
        + 'static,
    ) {
        let recorder = match self.record_connection(recording).await {
            Ok(recorder) => recorder,
            Err(error) => {
                error!(channel=%id, ?error, "Refusing a port forward that cannot be recorded");
                let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                self.close_for_unrecordable_forward(error).await;
                return;
            }
        };
        self.open_server_channel_in_background(id, open);
        if let Some(channel_state) = self.channels.get_mut(&id) {
            channel_state.traffic_recorder = recorder;
        }
    }

    /// Who this session's recordings belong to, carried on a failed
    /// recording's alert line.
    fn recording_owner(&self) -> RecordingOwner {
        RecordingOwner {
            protocol: "ssh",
            user: self
                .user_info
                .as_ref()
                .map_or_else(String::new, |u| u.username.clone()),
            target: self
                .auth_state
                .as_ref()
                .map_or_else(String::new, |(_, target)| target.clone()),
        }
    }

    /// `None` when recording is disabled. On an error the connection must
    /// not be forwarded
    async fn record_connection(
        &mut self,
        recording: TrafficRecording,
    ) -> Result<Option<ConnectionRecorder>> {
        let owner = self.recording_owner();
        let TargetSessionState::Stamped(session) = &mut self.target_session else {
            debug!("No target session to record a port forward under");
            return Err(WarpgateError::SessionNotRecorded.into());
        };
        session
            .record_connection(&self.services.recordings, &owner, recording)
            .await
    }

    pub fn emit_pty_output(&self, data: &[u8]) -> Result<()> {
        self.emit_pty_bytes(&Bytes::copy_from_slice(data))
    }

    /// Every terminal is sent the same `data`, not a copy: what it holds is held
    /// until the last was sent it.
    fn emit_pty_bytes(&self, data: &Bytes) -> Result<()> {
        let channels = self
            .channels
            .values()
            .filter(|c| c.has_pty())
            .filter_map(Channel::server_id);
        for channel in channels {
            if let Some(session) = self.session_handle.clone() {
                self.channel_writer
                    .write(session, channel.0, data.clone(), None)?;
            }
        }
        Ok(())
    }

    pub fn emit_service_message(&self, msg: &str) -> Result<()> {
        debug!("Service message: {}", msg);

        self.emit_pty_output(self.service_output.render_message(msg).as_bytes())
    }

    pub fn emit_pty_error(&self, msg: &str) -> Result<()> {
        self.emit_pty_output(self.service_output.render_error(msg).as_bytes())
    }

    /// Tell every client session why its target cannot be used: a terminal in
    /// its output, a command or program on its stderr.
    fn emit_target_error(&self, msg: &str) -> Result<()> {
        self.emit_pty_error(msg)?;
        self.emit_stderr_error(msg)
    }

    fn emit_stderr_error(&self, msg: &str) -> Result<()> {
        let Some(session) = self.session_handle.as_ref() else {
            return Ok(());
        };
        let line = Bytes::from(format!("Warpgate: {msg}\n"));
        for channel in self
            .channels
            .values()
            .filter(|c| c.has_stderr())
            .filter_map(Channel::server_id)
        {
            self.channel_writer.write_extended(
                session.clone(),
                channel.0,
                SSH_EXTENDED_DATA_STDERR,
                line.clone(),
                None,
            )?;
        }
        Ok(())
    }

    async fn fail_on_channel_writer_error(&mut self, error: anyhow::Error) -> Result<()> {
        warn!(?error, "Failed to send SSH channel data");
        self.request_disconnect();
        self.disconnect_server().await;
        Err(error)
    }

    /// A forward was refused because its recording could not start or its
    /// setup record could not be written. With unrecorded sessions refused the
    /// whole session closes, as for a shell; otherwise only the forward is
    /// refused.
    async fn close_for_unrecordable_forward(&mut self, error: anyhow::Error) {
        if self.services.recordings.refuses_unrecorded_sessions() {
            let _ = self.fail_on_recording_error(error).await;
        }
    }

    /// A recorded session must not continue unrecorded
    ///
    /// The failure itself was reported once, with the pinned log line, where it
    /// happened; only a session whose recording is required gets here. The client
    /// is told which it was: a [`WarpgateError::SessionNotRecorded`] is a recording
    /// that could not start, anything else one that failed to write.
    async fn fail_on_recording_error(&mut self, error: anyhow::Error) -> Result<()> {
        let reason = if matches!(
            error.downcast_ref::<WarpgateError>(),
            Some(WarpgateError::SessionNotRecorded)
        ) {
            warn!(session = %self.id, "Closing the connection: its recording could not be started");
            WarpgateError::SessionNotRecorded
        } else {
            warn!(session = %self.id, ?error, "Closing the connection: its recording failed");
            WarpgateError::SessionRecordingFailed
        }
        .to_string();
        self.recording_refused = true;
        let _ = self.emit_pty_error(&reason);
        self.disconnect_description = reason;
        self.request_disconnect();
        self.disconnect_server().await;
        Err(error)
    }

    /// Start connecting to the target if we aren't already.
    ///
    /// Timing of this call is important because if the client connection is
    /// an interactive session *in principle* (e.g a normal interactive OpenSSH
    /// session but maybe with some port forwards or agent)
    /// Ideally, it needs to be called by the time we already have the interactive
    /// channel open if we will ever have one to prevent bugs like
    /// https://github.com/warp-tech/warpgate/issues/1286
    /// where a PTY channel is required for the host key prompt, but we've connected
    /// faster than the client could open one.
    pub async fn maybe_connect_remote(&mut self) -> Result<()> {
        // A session closed for its recording never reaches the target, whichever
        // caller asks: a failed stamp from the target menu leaves the target
        // selected and the event loop running, with requests already queued for
        // the target.
        if self.recording_refused {
            return Err(WarpgateError::SessionNotRecorded.into());
        }
        if self.rc_state != RCState::NotInitialized {
            return Ok(());
        }

        let admitted = match std::mem::replace(&mut self.target, TargetSelection::None) {
            TargetSelection::None => {
                anyhow::bail!("Invalid session state (target not set)")
            }
            TargetSelection::Menu => {
                self.target = TargetSelection::Menu;
                return Ok(());
            }
            TargetSelection::NotFound(name) => {
                self.emit_service_message(&format!("Selected target not found: {name}"))?;
                self.disconnect_server().await;
                anyhow::bail!("Target not found: {name}");
            }
            // Claim the attempt: the gate runs off to the side with the
            // authorization, and the selection state is the claim. Resumes in
            // the `Event::AdminApprovalResolved` handler.
            TargetSelection::PendingApproval(authorization) => {
                self.target = TargetSelection::AwaitingApproval;
                self.spawn_admin_approval_gate(authorization);
                return Ok(());
            }
            // Nothing to dial while the gate holds the session.
            TargetSelection::AwaitingApproval => {
                self.target = TargetSelection::AwaitingApproval;
                return Ok(());
            }
            TargetSelection::Found(admitted) => admitted,
            TargetSelection::Connected => {
                self.target = TargetSelection::Connected;
                return Ok(());
            }
        };

        self.connect_remote(admitted).await?;
        self.target = TargetSelection::Connected;
        Ok(())
    }

    /// Wait for approval in a background task, report back via Event::AdminApprovalResolved
    fn spawn_admin_approval_gate(&self, authorization: TargetAuthorization<TargetSSHOptions>) {
        let services = self.services.clone();
        let session_id = self.id;
        let remote_ip = self.remote_address.ip();
        let cancel = self.disconnect_token.clone();
        let event_sender = self.event_sender.clone();
        let notify_sender = self.event_sender.clone();
        let auth_state = self.auth_state.as_ref().map(|(state, _)| state.clone());

        tokio::spawn(async move {
            let credentials = match auth_state {
                Some(state) => state.lock().await.remembered_by(),
                None => RememberApprovalBy::Nothing,
            };
            let gate = services.require_admin_approval(
                authorization,
                session_id,
                GatedConnection {
                    remote_ip: Some(remote_ip),
                    credentials,
                },
                || async move {
                    let _ = notify_sender.send_once(Event::AdminApprovalPending).await;
                    Ok::<_, WarpgateError>(())
                },
            );

            let approved = tokio::select! {
                // A client that is gone wins over an approval that arrives at
                // the same moment: no target is started for it.
                biased;
                () = cancel.cancelled() => None,
                outcome = gate => outcome.map_or_else(
                    |error| {
                        error!(%error, "Failed to hold the session for administrator approval");
                        None
                    },
                    GateOutcome::approved,
                ),
            };
            let _ = event_sender
                .send_once(Event::AdminApprovalResolved { approved })
                .await;
        });
    }

    /// The dial consumes the capability minted when the target session started.
    async fn connect_remote(&mut self, admitted: AdmittedTarget<TargetSSHOptions>) -> Result<()> {
        let ssh_chain = resolve_approved_ssh_chain(&self.services, admitted).await?;

        let visual_chain = self.make_visual_connection_chain(&ssh_chain[..]).await?;
        self.rc_state = RCState::Connecting;
        self.send_command(RCCommand::Connect(ssh_chain))
            .map_err(|_| anyhow::anyhow!("cannot send command"))?;
        self.emit_pty_output(b"\r\n")?;
        self.service_output.start_progress(visual_chain).await;
        Ok(())
    }

    async fn make_visual_connection_chain(
        &self,
        ssh_chain: &[ResolvedSshChainHost],
    ) -> Result<Vec<VisualConnectionChainItem>, WarpgateError> {
        let maybe_ext_url =
            construct_external_url(None, &*self.services.config.lock().await, None).await;
        let warpgate_item = match maybe_ext_url {
            Ok(url) => VisualConnectionChainItem::Link {
                text: "Warpgate".into(),
                url: url.to_string(),
            },
            Err(_) => VisualConnectionChainItem::Text("Warpgate".into()),
        };

        let mut display = vec![VisualConnectionChainItem::Text("You".into()), warpgate_item];
        display.extend(
            ssh_chain
                .iter()
                .map(|host| VisualConnectionChainItem::Text(host.name.clone())),
        );

        Ok(display)
    }

    async fn handle_menu_event(&mut self, action: MenuEvent) -> Result<()> {
        if !matches!(self.target, TargetSelection::Menu) {
            return Ok(());
        }
        match action {
            MenuEvent::Render(frame) => self.emit_pty_bytes(&frame)?,
            MenuEvent::Abort => {
                self.end_target_selection_menu();
                self.emit_service_message("Session closed")?;
                self.request_disconnect();
                self.disconnect_server().await;
            }
            MenuEvent::Selected(target_id) => {
                // Also one that a newer terminal has just been given
                self.end_target_selection_menu();
                // The proof stored when the login's auth state was accepted;
                // absent for ticket sessions, which never reach the menu.
                let identity =
                    self.authorized_identity
                        .clone()
                        .ok_or(WarpgateError::InconsistentState(
                            "No authorized identity".into(),
                        ))?;
                // The menu may have been open for a long time: role, approval
                // requirement, connection options or the target's very
                // existence may have changed since, so authorize the current row.
                let config_provider = self.services.config_provider.as_ref();
                let authorization = match config_provider.get_target_by_id(target_id).await? {
                    Some(target) => self
                        .services
                        .authorize_target(&identity, target, self.request_origin())
                        .await?
                        .and_then(|a| a.narrow::<TargetSSHOptions>().ok()),
                    None => None,
                };
                let Some(authorization) = authorization else {
                    warn!(
                        "Target {} not authorized for user {}",
                        target_id, identity.username
                    );
                    self.emit_service_message("Access denied")?;
                    self.request_disconnect();
                    self.disconnect_server().await;
                    return Ok(());
                };
                let started = self
                    .server_handle
                    .lock()
                    .await
                    .start_target_session(authorization)
                    .await?;
                match started {
                    TargetSessionStart::Started(admitted) => {
                        self.stamp_approved_target(admitted).await?;
                    }
                    TargetSessionStart::NeedsApproval(authorization) => {
                        self.target = TargetSelection::PendingApproval(authorization);
                    }
                }
                // clear screen ; cursor to 1;1
                self.emit_pty_output(b"\x1b[2J\x1b[H")?;
                self.maybe_connect_remote().await?;
            }
        }

        Ok(())
    }

    fn handle_event<'a>(
        &'a mut self,
        event: Event,
    ) -> Pin<Box<dyn Future<Output = Result<(), WarpgateError>> + Send + 'a>> {
        async move {
            match event {
                Event::Client(RCEvent::Done) => Err(WarpgateError::SessionEnd)?,
                Event::ServerHandler(ServerHandlerEvent::Disconnect) => {
                    Err(WarpgateError::SessionEnd)?;
                }
                Event::Client(e) => {
                    let e = if let Some(ch) = e.channel()
                        && let Some(channel) = self.channels.get_mut(&ch)
                    {
                        match channel.try_defer(e, || self.intake.take_slot()) {
                            Ok(()) => {
                                debug!(channel=%ch, "Deferring event until the channel open resolves");
                                return Ok(());
                            }
                            Err(e) => e,
                        }
                    } else {
                        e
                    };
                    debug!(event=%variant_name(&e), "Event");
                    let span = self.make_logging_span();
                    if let Err(err) = self.handle_remote_event(e).instrument(span).await {
                        error!("Client event handler error: {:?}", err);
                        // break;
                    }
                }
                Event::ServerHandler(e) => {
                    // An event for a channel id no registered channel carries can
                    // only refer to a pending server-initiated open: the client
                    // learns of such channels no earlier than from the confirmation
                    // that resolves the open. Without any open in flight an unknown
                    // id is simply bogus and is left to the handler to reject.
                    if let Some(ch) = e.existing_channel()
                        && self.channels.uuid_for(ch).is_none()
                        && self.channels.pending_server_opens() > 0
                    {
                        debug!(channel=%ch.0, event=%variant_name(&e), "Deferring event until the channel open resolves");
                        self.deferred_server_events.push(e);
                        return Ok(());
                    }
                    let span = self.make_logging_span();
                    if let Err(err) = self.handle_server_handler_event(e).instrument(span).await {
                        error!("Server event handler error: {:?}", err);
                        // break;
                    }
                }
                Event::Command(command) => {
                    debug!(?command, "Session control");
                    if let Err(err) = self.handle_session_control(command).await {
                        error!("Command handler error: {:?}", err);
                        // break;
                    }
                }
                Event::ServiceOutput(data) => {
                    if let Some(frame) = self.service_output.take_frame(&data) {
                        let _ = self.emit_pty_output(&frame);
                    }
                }
                // Not from a menu that is over: its last terminal has closed, or
                // a target was selected in another one's.
                Event::Menu(_) if self.menu.is_none() => (),
                Event::Menu(action) => {
                    if let Err(err) = self.handle_menu_event(action).await {
                        error!(?err, "Menu loop action handler error");
                    }
                }
                Event::AdminApprovalPending => {
                    self.emit_service_message(
                        "Waiting for an administrator to approve this session...",
                    )?;
                }
                Event::AdminApprovalResolved { approved } => {
                    if !matches!(self.target, TargetSelection::AwaitingApproval) {
                        // The user has aborted the wait by now
                        return Ok(());
                    }
                    self.target = TargetSelection::None;
                    // The client may have gone after the approval was given
                    // but before this event was handled: start nothing for it.
                    let approved = approved.filter(|_| !self.disconnect_token.is_cancelled());
                    let Some(approved) = approved else {
                        self.emit_service_message("Session was not approved by an administrator")?;
                        self.request_disconnect();
                        self.disconnect_server().await;
                        return Ok(());
                    };
                    let admitted = self
                        .server_handle
                        .lock()
                        .await
                        .register_approved_target_session(approved)
                        .await?;

                    self.stamp_approved_target(admitted).await?;
                    self.maybe_connect_remote().await?;
                }
                Event::ClientChannelOpenResult(id, result) => {
                    let span = self.make_logging_span();
                    self.finish_client_channel_open(id, result)
                        .instrument(span)
                        .await?;
                }
                Event::ServerChannelOpenResult(id, result) => {
                    match result {
                        Ok(server_channel_id) => {
                            if let Some(deferred) =
                                self.channels.confirm_server_open(id, server_channel_id)
                            {
                                self.replay_deferred(deferred).await?;
                            } else {
                                debug!(channel=%id, "Open resolved for an already-closed channel");
                                self.replay_deferred_server_events().await?;
                            }
                        }
                        Err(error) => {
                            warn!(channel=%id, ?error, "Failed to open a channel to the client");
                            // Tear the entry down now — its deferred events die
                            // with the open they were waiting on, and the
                            // target's eventual Close reply must find no
                            // Opening entry to be deferred onto.
                            self.channels.close(id);
                            let _ =
                                self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                            self.replay_deferred_server_events().await?;
                        }
                    }
                }
                Event::MenuRedraw(_, _) | Event::ConsoleInput(_) => (),
            }
            Ok(())
        }
        .boxed()
    }

    async fn stamp_approved_target(
        &mut self,
        admitted: AdmittedTarget<TargetSSHOptions>,
    ) -> Result<()> {
        let awaiting = std::mem::replace(
            &mut self.target_session,
            TargetSessionState::Stamped(StampedTargetSession {
                id: admitted.id(),
                traffic_recorders: HashMap::new(),
            }),
        );
        self.target_env.clone_from(&admitted.options().env);
        self.target = TargetSelection::Found(admitted);
        let TargetSessionState::Awaiting {
            recordings,
            direct_opens,
        } = awaiting
        else {
            return Ok(());
        };
        for (channel_id, metadata) in recordings {
            self.start_terminal_recording(channel_id, metadata).await?;
        }
        for open in direct_opens {
            self._channel_open(
                open.channel,
                open.operation,
                Some(open.recording),
                open.open_handle,
            )
            .await;
        }
        Ok(())
    }

    /// Re-dispatch everything held back while a channel's open was in flight.
    /// Events whose channel is still opening are deferred again by
    /// [`Self::handle_event`], so overlapping opens replay safely
    async fn replay_deferred(&mut self, deferred: Vec<DeferredEvent>) -> Result<(), WarpgateError> {
        for (event, slot) in deferred {
            if let Some(slot) = slot {
                self.intake.restore_slot(slot);
            }
            self.handle_event(Event::Client(event)).await?;
        }
        self.replay_deferred_server_events().await
    }

    async fn replay_deferred_server_events(&mut self) -> Result<(), WarpgateError> {
        for event in std::mem::take(&mut self.deferred_server_events) {
            self.handle_event(Event::ServerHandler(event)).await?;
        }
        Ok(())
    }

    async fn start_target_selection_menu(&mut self, channel_id: Uuid) -> Result<()> {
        // Given back if the menu does not start.
        let place = match &self.menu {
            Some(menu) => Some(menu.place()),
            None => self.channel_inputs.memory().menu_place().map(Arc::new),
        };
        let Some(place) = place else {
            self.emit_service_message("Too many connections")?;
            self.request_disconnect();
            self.disconnect_server().await;
            return Ok(());
        };
        let menu_event_subscription = self
            .hub
            .subscribe(|e| matches!(e, Event::MenuRedraw(_, _) | Event::ConsoleInput(_)))
            .await;

        let user_info = self
            .user_info
            .as_ref()
            .ok_or(WarpgateError::InconsistentState("No username".into()))?;
        let username = user_info.username.as_str();

        let authorized_ids = self
            .services
            .config_provider
            .authorized_target_ids(user_info.id)
            .await?;

        let mut authorized_targets = self
            .services
            .config_provider
            .list_targets()
            .await?
            .into_iter()
            .filter(|target| authorized_ids.contains(&target.id))
            .filter_map(|target| match target.options.clone() {
                TargetOptions::Ssh(mut options) => {
                    if options.username.is_empty() {
                        options.username = username.to_string();
                    }
                    Some((target, options))
                }
                _ => None,
            })
            .collect::<Vec<_>>();

        authorized_targets.sort_by(|(left, _), (right, _)| left.name.cmp(&right.name));

        let screen = self
            .channels
            .get(&channel_id)
            .and_then(|c| c.pty_size.as_ref())
            .map_or((220, 24), PtyRequest::screen_size);

        // Takes the place of the menu another terminal started: there is one,
        // shown in all of them.
        self.menu = Some(spawn_target_menu_loop(
            self.id,
            username.to_string(),
            authorized_targets,
            menu_event_subscription,
            self.event_sender.clone(),
            screen,
            self.menu_frames.clone(),
            place,
        )?);
        Ok(())
    }

    fn end_target_selection_menu(&mut self) {
        self.menu = None;
    }

    async fn maybe_start_target_selection_menu(&mut self, channel_id: Uuid) -> Result<()> {
        if matches!(self.target, TargetSelection::Menu)
            && self.channels.get(&channel_id).is_some_and(Channel::has_pty)
        {
            self.start_target_selection_menu(channel_id).await?;
        }

        Ok(())
    }

    async fn handle_server_handler_event(&mut self, event: ServerHandlerEvent) -> Result<()> {
        match event {
            ServerHandlerEvent::Authenticated(handle) => {
                if self.no_room {
                    self.close_for_no_room(handle.0);
                } else {
                    self.session_handle = Some(handle.0);
                }
            }

            ServerHandlerEvent::ChannelOpenSession(server_channel_id, reply) => {
                if !self.admit_client_open(server_channel_id) {
                    return Ok(());
                }
                info!(channel=%server_channel_id.0, "Opening session channel");
                self._channel_open(
                    server_channel_id,
                    ChannelOperation::OpenShell,
                    None,
                    reply.0,
                )
                .await;
            }

            ServerHandlerEvent::SubsystemRequest(server_channel_id, name, reply) => {
                let accepted = self
                    ._channel_subsystem_request(server_channel_id, name)
                    .await?;
                let _ = reply.send(accepted);
            }

            ServerHandlerEvent::PtyRequest(server_channel_id, request, reply) => {
                let channel_id = self.map_channel(server_channel_id)?;
                let Some(channel_state) = self.channels.get_mut(&channel_id) else {
                    return Err(WarpgateError::InconsistentState(
                        "PTY requested for a channel that was never opened".into(),
                    )
                    .into());
                };
                channel_state.pty_size = Some(request.size_only());
                if let Err(error) = channel_state.audit.on_resize(&request).await {
                    return self.fail_on_recording_error(error.into()).await;
                }

                self.send_command(RCCommand::Channel(
                    channel_id,
                    ChannelOperation::RequestPty(request),
                ))?;
                if let Some(channel_state) = self.channels.get_mut(&channel_id) {
                    channel_state.mark_pty();
                }
                let _ = reply.send(());
            }

            ServerHandlerEvent::ShellRequest(server_channel_id, reply) => {
                let channel_id = self.map_channel(server_channel_id)?;
                // The recording starts before the target is dialled, so a
                // refused session never reaches it.
                self.start_terminal_recording(
                    channel_id,
                    shell_recording_metadata(server_channel_id),
                )
                .await?;
                self.end_request_wait(channel_id);
                self.maybe_connect_remote().await?;
                self.maybe_start_target_selection_menu(channel_id).await?;
                self.inject_own_env(channel_id);
                let _ = self.send_command(RCCommand::Channel(
                    channel_id,
                    ChannelOperation::RequestShell,
                ));
                self.maybe_start_command_detector(channel_id);

                info!(%channel_id, "Opening shell");

                let _ = reply.send(true);
            }

            ServerHandlerEvent::AuthPublicKey(username, key, reply) => {
                let _ = reply.send(self._auth_publickey(username, key).await);
            }

            ServerHandlerEvent::AuthPublicKeyOffer(username, key, reply) => {
                let _ = reply.send(self._auth_publickey_offer(username, key).await);
            }

            ServerHandlerEvent::AuthPassword(username, password, reply) => {
                let _ = reply.send(self._auth_password(username, password).await);
            }

            ServerHandlerEvent::AuthKeyboardInteractive(username, responses, reply) => {
                let _ = reply.send(self._auth_keyboard_interactive(username, responses).await?);
            }

            ServerHandlerEvent::Data(channel, data, reply) => {
                self._data(channel, data).await?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::TerminalInput(channel, data, reply) => {
                let channel_id = self.map_channel(channel)?;
                let taken = self.recording_refused
                    || self.takes_terminal_input(channel_id, &data).await?
                    || matches!(self.target, TargetSelection::Menu);
                let _ = reply.send(taken);
            }

            ServerHandlerEvent::MergedData(channel, data, reply) => {
                let channel_id = self.map_channel(channel)?;
                self.data_for_target(channel_id, data).await?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::ExtendedData(channel, data, code, reply) => {
                self._extended_data(channel, code, data)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::ChannelClose(channel, reply) => {
                self._channel_close(channel)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::ChannelInputRefused(channel, reply) => {
                self._channel_input_refused(channel);
                let _ = reply.send(());
            }

            ServerHandlerEvent::ChannelEof(channel, reply) => {
                self._channel_eof(channel)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::WindowChangeRequest(channel, request, reply) => {
                self._window_change_request(channel, request).await?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::Signal(channel, signal, reply) => {
                self._channel_signal(channel, signal)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::ExecRequest(channel, data, reply) => {
                self._channel_exec_request(channel, data).await?;
                let _ = reply.send(true);
            }

            ServerHandlerEvent::ChannelOpenDirectTcpIp(channel, params, reply) => {
                self._channel_open_direct_tcpip(channel, params, reply.0)
                    .await;
            }

            ServerHandlerEvent::ChannelOpenDirectStreamlocal(channel, path, reply) => {
                self._channel_open_direct_streamlocal(channel, path, reply.0)
                    .await;
            }

            ServerHandlerEvent::EnvRequest(channel, name, value, reply) => {
                self._channel_env_request(channel, name, value)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::X11Request(channel, request, reply) => {
                if self.refuses_unrecordable_forwarding("X11").await {
                    let _ = reply.send(false);
                } else {
                    self._channel_x11_request(channel, request).await?;
                    let _ = reply.send(true);
                }
            }

            ServerHandlerEvent::TcpIpForward(address, port, reply) => {
                self._tcpip_forward(address, port, reply).await;
            }

            ServerHandlerEvent::CancelTcpIpForward(address, port, reply) => {
                self._cancel_tcpip_forward(address, port, reply);
            }

            ServerHandlerEvent::StreamlocalForward(socket_path, reply) => {
                self._streamlocal_forward(socket_path, reply).await;
            }

            ServerHandlerEvent::CancelStreamlocalForward(socket_path, reply) => {
                self._cancel_streamlocal_forward(socket_path, reply);
            }

            ServerHandlerEvent::AgentForward(channel, reply) => {
                if self.refuses_unrecordable_forwarding("agent").await {
                    let _ = reply.send(false);
                } else {
                    self._agent_forward(channel)?;
                    let _ = reply.send(true);
                }
            }

            ServerHandlerEvent::RequestCharge(channel, charge) => {
                // Dropped here when the channel or the target is gone, as the
                // request before it was.
                if let Ok(channel_id) = self.map_channel(channel) {
                    let _ = self.send_command(RCCommand::Channel(
                        channel_id,
                        ChannelOperation::RequestCharge(charge),
                    ));
                }
            }

            ServerHandlerEvent::Disconnect => (),
        }

        Ok(())
    }

    pub async fn handle_session_control(&mut self, command: SessionHandleCommand) -> Result<()> {
        match command {
            SessionHandleCommand::Close => {
                let _ = self.emit_service_message("Session closed by admin");
                info!("Session closed by admin");
                self.request_disconnect();
                self.disconnect_server().await;
            }
        }
        Ok(())
    }

    pub async fn handle_remote_event(&mut self, event: RCEvent) -> Result<()> {
        match event {
            RCEvent::HopConnected => {
                self.service_output.notify_hop_connected().await;
            }
            RCEvent::State(state) => {
                self.rc_state = state;
                match &self.rc_state {
                    RCState::Connected => {
                        self.channel_inputs.target_connected();
                        let msg = self
                            .service_output
                            .render_final_success_static_frame()
                            .await;
                        let _ = self.emit_pty_output(msg.as_bytes());
                    }
                    RCState::Disconnected => {
                        self.service_output.stop_progress();
                        self.disconnect_server().await;
                    }
                    _ => {}
                }
            }
            RCEvent::ConnectionError(error) => {
                self.service_output.stop_progress();

                match error {
                    ConnectionError::HostKeyMismatch {
                        received_key_type,
                        received_key_base64,
                        known_key_type,
                        known_key_base64,
                    } => {
                        let output = self.service_output.render_host_key_mismatch(
                            (&known_key_type, &known_key_base64),
                            (&received_key_type.to_string(), &received_key_base64),
                        );
                        self.emit_pty_output(output.as_bytes())?;
                        let _ = self.emit_stderr_error(
                            "The target's host key does not match the known one",
                        );
                    }
                    ConnectionError::Authentication => {
                        let _ = self.emit_target_error(
                            "SSH target rejected Warpgate's authentication request",
                        );
                    }
                    error => {
                        let _ = self.emit_target_error(&format!(
                            "Target connection failed: {}",
                            error.user_facing_reason()
                        ));
                    }
                }
            }
            RCEvent::Error(e) => {
                self.service_output.stop_progress();
                let _ = self.emit_target_error(&format!("Error: {}", e.user_facing_reason()));
                self.disconnect_server().await;
            }
            RCEvent::Output(channel, data) => {
                // Once closed for its recording, nothing more reaches the
                // client, whatever is still queued ahead of the disconnect.
                if self.recording_refused {
                    return Ok(());
                }
                if self.drops_before_request(channel, "target") {
                    return Ok(());
                }
                if let Some(channel_state) = self.channels.get_mut(&channel)
                    && let Err(error) = channel_state.record_output(&data).await
                {
                    return self.fail_on_recording_error(error).await;
                }

                let slot = self.intake.take_slot();
                if let Some((handle, id)) = self.client_channel(&channel)?
                    && let Err(error) = self.channel_writer.write(handle, id, data, slot)
                {
                    return self.fail_on_channel_writer_error(error).await;
                }
            }
            RCEvent::Close(channel) => {
                let slot = self.intake.take_slot();
                match self.client_channel(&channel) {
                    Ok(Some((handle, id))) => {
                        self.release_held_eof(&channel, &handle, id, None)?;
                        self.channel_writer.close(handle, id, slot)?;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        // Not necessarily a bug: this is reached from both
                        // sides, so the client half may have closed first.
                        debug!(%channel, ?error, "Target closed a channel already gone from the registry");
                    }
                }
                // The registry entry is the only record of the client-side
                // channel number. If the client half has already gone (its own
                // close removed it, and removed its input state with it), no
                // input can still be waiting, so there is nothing to signal
                // and nothing to leave behind.
                if let Some(server_id) = self.channels.get(&channel).and_then(Channel::server_id) {
                    self.channel_inputs.target_closed(u32::from(server_id.0));
                }
                self.channels.close(channel);
            }
            RCEvent::Eof(channel) => {
                let held = self
                    .channels
                    .get_mut(&channel)
                    .is_some_and(Channel::hold_eof);
                if !held && let Some((handle, id)) = self.client_channel(&channel)? {
                    let slot = self.intake.take_slot();
                    self.channel_writer.eof(handle, id, slot)?;
                }
            }
            RCEvent::ExitStatus(channel, code) => {
                if let Some((handle, id)) = self.client_channel(&channel)? {
                    // Whichever of the two is the last to be written has the slot.
                    let slot = self.intake.take_slot();
                    let (slot, eof_slot) = self.split_slot(&channel, slot);
                    self.channel_writer
                        .exit_status(handle.clone(), id, code, slot)?;
                    self.release_held_eof(&channel, &handle, id, eof_slot)?;
                }
            }
            RCEvent::ExitSignal {
                channel,
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            } => {
                if let Some((handle, id)) = self.client_channel(&channel)? {
                    let slot = self.intake.take_slot();
                    let (slot, eof_slot) = self.split_slot(&channel, slot);
                    self.channel_writer.exit_signal(
                        handle.clone(),
                        id,
                        signal_name,
                        core_dumped,
                        error_message,
                        lang_tag,
                        slot,
                    )?;
                    self.release_held_eof(&channel, &handle, id, eof_slot)?;
                }
            }
            RCEvent::ExtendedData { channel, data, ext } => {
                // Once closed for its recording, nothing more reaches the
                // client, whatever is still queued ahead of the disconnect.
                if self.recording_refused {
                    return Ok(());
                }
                if self.drops_before_request(channel, "target") {
                    return Ok(());
                }
                if let Some(channel_state) = self.channels.get_mut(&channel)
                    && let Err(error) = channel_state.audit.on_error_output(&data).await
                {
                    return self.fail_on_recording_error(error.into()).await;
                }
                let slot = self.intake.take_slot();
                if let Some((handle, id)) = self.client_channel(&channel)?
                    && let Err(error) = self
                        .channel_writer
                        .write_extended(handle, id, ext, data, slot)
                {
                    return self.fail_on_channel_writer_error(error).await;
                }
            }
            RCEvent::Opened(_) | RCEvent::Done | RCEvent::HostKeyReceived(..) => {}
            RCEvent::HostKeyUnknown(key, _, _, stored, reply) => {
                self.handle_unknown_host_key(key, stored, reply).await?;
            }
            RCEvent::ForwardedTcpIp(id, params, waiting) => {
                // Once closed for its recording, no forward queued ahead of the
                // disconnect is opened to the client.
                if self.recording_refused {
                    return Ok(());
                }
                if let Some(session) = self.session_handle.clone() {
                    #[allow(clippy::unwrap_used)]
                    let recording = (
                        TrafficRecorderKey::Tcp(
                            params.originator_address.clone(),
                            params.originator_port,
                        ),
                        SshRecordingMetadata::ForwardedTcpIp {
                            host: params.originator_address.clone(),
                            port: params.originator_port as u16,
                        },
                        TrafficConnectionParams::Tcp {
                            dst_addr: Ipv4Addr::from_str("2.2.2.2").unwrap(),
                            dst_port: params.connected_port as u16,
                            src_addr: Ipv4Addr::from_str("1.1.1.1").unwrap(),
                            src_port: params.originator_port as u16,
                        },
                    );
                    self.open_forwarded_channel(id, recording, async move {
                        let _waiting = waiting;
                        session
                            .channel_open_forwarded_tcpip(
                                params.connected_address,
                                params.connected_port,
                                params.originator_address,
                                params.originator_port,
                            )
                            .await
                    })
                    .await;
                }
            }
            RCEvent::ForwardedStreamlocal(id, params, waiting) => {
                if self.recording_refused {
                    return Ok(());
                }
                if let Some(session) = self.session_handle.clone() {
                    let recording = (
                        TrafficRecorderKey::Socket(params.socket_path.clone()),
                        SshRecordingMetadata::ForwardedSocket {
                            path: params.socket_path.clone(),
                        },
                        TrafficConnectionParams::Socket {
                            socket_path: params.socket_path.clone(),
                        },
                    );
                    self.open_forwarded_channel(id, recording, async move {
                        let _waiting = waiting;
                        session
                            .channel_open_forwarded_streamlocal(params.socket_path)
                            .await
                    })
                    .await;
                }
            }
            RCEvent::ForwardedAgent(id, waiting) => {
                if self.refuses_unrecordable_forwarding("agent").await {
                    let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                } else if let Some(session) = self.session_handle.clone() {
                    self.open_server_channel_in_background(id, async move {
                        let _waiting = waiting;
                        session.channel_open_agent().await
                    });
                }
            }
            RCEvent::X11(id, originator_address, originator_port, waiting) => {
                if self.refuses_unrecordable_forwarding("X11").await {
                    let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                } else if let Some(session) = self.session_handle.clone() {
                    self.open_server_channel_in_background(id, async move {
                        let _waiting = waiting;
                        session
                            .channel_open_x11(originator_address, originator_port)
                            .await
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_unknown_host_key(
        &self,
        key: PublicKey,
        stored: bool,
        reply: oneshot::Sender<bool>,
    ) -> Result<()> {
        let mode = Parameters::Entity::get(&self.services.db)
            .await?
            .ssh_host_key_verification;

        // `Ignore` never gets here - the key is accepted without a lookup.
        if mode == SshHostKeyVerificationMode::AutoAccept {
            let _ = reply.send(true);
            info!("Accepted untrusted host key (auto-accept is enabled)");
            return Ok(());
        }

        if mode == SshHostKeyVerificationMode::AutoReject {
            let _ = reply.send(false);
            info!("Rejected untrusted host key (auto-reject is enabled)");
            return Ok(());
        }

        self.service_output.stop_progress();

        if !self.channels.values().any(Channel::has_pty) {
            warn!(
                "Target host key is not trusted, but there is no active PTY channel to show the trust prompt on."
            );
            warn!(
                "Connect to this target with an interactive session once to accept the host key."
            );
            self.request_disconnect();
            anyhow::bail!("No PTY channel to show an interactive prompt on")
        }

        self.emit_service_message(&format!(
            "Host key ({}): {}",
            key.algorithm(),
            key.public_key_base64()
        ))?;
        self.emit_service_message(&format!(
            "There is no trusted {} key for this host.",
            key.algorithm()
        ))?;
        if !stored {
            self.emit_service_message(
                "It will not be stored, as other targets rely on it too: you are asked again next time.",
            )?;
        }
        self.emit_service_message("Trust this key? (y/n)")?;

        let mut sub = self
            .hub
            .subscribe(|e| matches!(e, Event::ConsoleInput(_)))
            .await;

        self.host_key_trust_prompt_active
            .store(true, Ordering::SeqCst);

        let service_output = self.service_output.clone();
        let prompt_active = self.host_key_trust_prompt_active.clone();
        tokio::spawn(async move {
            loop {
                match sub.recv().await {
                    Some(Event::ConsoleInput(data)) => {
                        if let Some(answer) = host_key_prompt_answer(&data) {
                            let _ = reply.send(answer);
                            break;
                        }
                    }
                    None => break,
                    _ => (),
                }
            }
            prompt_active.store(false, Ordering::SeqCst);
            service_output.show_progress();
        });

        Ok(())
    }

    async fn _channel_open_direct_tcpip(
        &mut self,
        channel: ServerChannelId,
        params: DirectTCPIPParams,
        open_handle: ClientOpenReply,
    ) {
        info!(%channel, "Opening direct TCP/IP channel from {}:{} to {}:{}", params.originator_address, params.originator_port, params.host_to_connect, params.port_to_connect);
        let key = TrafficRecorderKey::Tcp(params.host_to_connect.clone(), params.port_to_connect);
        let metadata = SshRecordingMetadata::DirectTcpIp {
            host: params.host_to_connect.clone(),
            port: params.port_to_connect as u16,
        };
        #[allow(clippy::unwrap_used)]
        let connection_params = TrafficConnectionParams::Tcp {
            dst_addr: Ipv4Addr::from_str("2.2.2.2").unwrap(),
            dst_port: params.port_to_connect as u16,
            src_addr: Ipv4Addr::from_str("1.1.1.1").unwrap(),
            src_port: params.originator_port as u16,
        };
        self._channel_open_direct(
            channel,
            ChannelOperation::OpenDirectTCPIP(params),
            (key, metadata, connection_params),
            open_handle,
        )
        .await;
    }

    async fn _channel_open_direct_streamlocal(
        &mut self,
        channel: ServerChannelId,
        path: String,
        open_handle: ClientOpenReply,
    ) {
        info!(%channel, "Opening direct streamlocal channel to {}", path);
        let key = TrafficRecorderKey::Socket(path.clone());
        let metadata = SshRecordingMetadata::DirectSocket { path: path.clone() };
        let connection_params = TrafficConnectionParams::Socket {
            socket_path: path.clone(),
        };
        self._channel_open_direct(
            channel,
            ChannelOperation::OpenDirectStreamlocal(path),
            (key, metadata, connection_params),
            open_handle,
        )
        .await;
    }

    async fn _channel_open_direct(
        &mut self,
        channel: ServerChannelId,
        operation: ChannelOperation,
        recording: TrafficRecording,
        open_handle: ClientOpenReply,
    ) {
        if !self.admit_client_open(channel) {
            return;
        }
        // Unlike a session channel — whose later shell/exec/subsystem request
        // dials the target — a direct channel is the whole interaction, so the
        // connection must be initiated here. It is initiated last: the forward's
        // recording starts before the target is dialled, and the remote client
        // holds the open until it is connected.
        if let TargetSessionState::Awaiting { direct_opens, .. } = &mut self.target_session {
            debug!(%channel, "Holding port forward until the target session starts");
            direct_opens.push(PendingDirectOpen {
                channel,
                operation,
                recording,
                open_handle,
            });
        } else {
            self._channel_open(channel, operation, Some(recording), open_handle)
                .await;
        }
        let _ = self.maybe_connect_remote().await;
    }

    /// Whether another client channel open may be taken on. A refused open's
    /// handle is dropped by the caller, which rejects it
    fn admit_client_open(&self, channel: ServerChannelId) -> bool {
        let held = match &self.target_session {
            TargetSessionState::Awaiting { direct_opens, .. } => direct_opens.len(),
            TargetSessionState::Stamped(_) => 0,
        };
        let opened = if self.rc_state == RCState::Connected {
            self.channels.pending_client_opens()
        } else {
            self.channels.values().count()
        };
        if held + opened >= MAX_PENDING_CHANNEL_OPENS {
            warn!(%channel, "Too many channel opens awaiting the target, refusing");
            return false;
        }
        true
    }

    /// Forward the client's channel open to the target without waiting for
    /// the answer, which arrives as [`Event::ClientChannelOpenResult`]. A
    /// target answers a port forward only after its own connect attempt, and
    /// the event loop must keep running until then
    async fn _channel_open(
        &mut self,
        channel: ServerChannelId,
        operation: ChannelOperation,
        recording: Option<TrafficRecording>,
        open_handle: ClientOpenReply,
    ) {
        // A forward's recording starts, and its setup record is written, before
        // the open reaches the target: a forward that cannot be recorded never
        // makes the target open a connection.
        let recorder = match recording {
            Some(recording) => match self.record_connection(recording).await {
                Ok(recorder) => Some(recorder),
                Err(error) => {
                    error!(%channel, ?error, "Refusing a port forward that cannot be recorded");
                    // Dropping the handle refuses the client's open.
                    drop(open_handle);
                    self.close_for_unrecordable_forward(error).await;
                    return;
                }
            },
            None => None,
        };
        let session = matches!(operation, ChannelOperation::OpenShell);
        let id = self
            .channels
            .begin_client_open(channel, session, open_handle, recorder);
        let sender = self.event_sender.clone();
        self.send_command_with_reply(
            RCCommand::Channel(id, operation),
            move |result| async move {
                let _ = sender
                    .send_once(Event::ClientChannelOpenResult(id, result))
                    .await;
            },
        );
    }

    /// Relay the target's answer to the client's channel open. The session
    /// task sends the confirmation and then replays the deferred target
    /// output, so server-speaks-first bytes never precede
    /// `CHANNEL_OPEN_CONFIRMATION` (#2328)
    async fn finish_client_channel_open(
        &mut self,
        id: Uuid,
        result: Result<(), SshClientError>,
    ) -> Result<(), WarpgateError> {
        match result {
            Ok(()) => {
                // The recorder is attached before the deferred output is
                // replayed, so the target's first bytes are recorded too.
                let recorder = self.channels.take_pending_recording(id).flatten();
                if let Some(deferred) = self.channels.accept_client_open(id, recorder).await {
                    self.replay_deferred(deferred).await?;
                } else {
                    debug!(channel=%id, "Open resolved for an already-closed channel");
                    let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                }
            }
            // No reply from a stuck target connection: already logged by
            // `send_command_with_reply`; the client gets a failed open.
            Err(
                SshClientError::Russh(russh::Error::ChannelOpenFailure(_))
                | SshClientError::NoReply(_),
            ) => {
                self.channels
                    .reject_client_open(id, ChannelOpenFailure::ConnectFailed)
                    .await;
            }
            // Logged where the room is counted.
            Err(SshClientError::TooManyChannels) => {
                self.channels
                    .reject_client_open(id, ChannelOpenFailure::ResourceShortage)
                    .await;
            }
            Err(error) => {
                error!(channel=%id, ?error, "Failed to open a channel to the target");
                self.channels.close(id);
            }
        }
        Ok(())
    }

    async fn _window_change_request(
        &mut self,
        server_channel_id: ServerChannelId,
        request: PtyRequest,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        let Some(channel_state) = self.channels.get_mut(&channel_id) else {
            return Err(WarpgateError::InconsistentState(
                "Window change for a channel that was never opened".into(),
            )
            .into());
        };
        channel_state.pty_size = Some(request.size_only());
        if let Err(error) = channel_state.audit.on_resize(&request).await {
            return self.fail_on_recording_error(error.into()).await;
        }

        if matches!(self.target, TargetSelection::Menu) {
            let (cols, rows) = request.screen_size();
            let _ = self
                .event_sender
                .try_send_once(Event::MenuRedraw(cols, rows))
                .await;
        }

        // Forward the new size even before the target connection is
        // established: the remote client buffers channel operations and
        // replays them in order once connected. Dropping it here leaves the
        // target shell at the size from the original `pty-req`, and clients
        // such as Tabby open the PTY at 80x24 and send their real size right
        // after the shell request (#2777). The same applies while the target
        // selection menu or an approval gate holds the session: the size the
        // client has by then is the one the target must get.
        if self.rc_state == RCState::Disconnected {
            return Ok(());
        }

        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::ResizePty(request),
        ))?;
        Ok(())
    }

    async fn _channel_exec_request(
        &mut self,
        server_channel_id: ServerChannelId,
        data: Bytes,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        let command = std::str::from_utf8(&data).inspect_err(|_| {
            error!(channel=%channel_id, command=%WITHHELD, command_length=data.len(), "Requested exec - invalid UTF-8");
        })?;
        info!(
            channel=%channel_id,
            command=%command_program(command),
            command_length=command.len(),
            "Exec command"
        );

        let mut should_record = !is_scp_transfer(command)
            || Parameters::Entity::get(&self.services.db)
                .await
                .map_or(true, |p| p.record_scp);
        if !should_record && self.refuses_the_unrecordable().await {
            warn!(
                session=%self.id,
                channel=%channel_id,
                "record_scp is off but recording is required, so the scp exec is recorded anyway"
            );
            should_record = true;
        }
        if !should_record {
            info!(channel=%channel_id, "Not recording SCP exec session");
        }

        if should_record {
            if let Some(channel_state) = self.channels.get_mut(&channel_id) {
                channel_state.audit.set_exec_command(command.to_string());
            }
            self.start_terminal_recording(
                channel_id,
                SshRecordingMetadata::Exec {
                    // HACK russh ChannelId is opaque except via Display
                    channel: server_channel_id.0.to_string().parse().unwrap_or_default(),
                },
            )
            .await?;
            self.maybe_start_command_detector(channel_id);
        }
        // Only now, with the recording started: a refused session never dials
        // the target, and a request refused above leaves the channel's data
        // dropped, not passed on unrecorded.
        self.end_request_wait(channel_id);
        let _ = self.maybe_connect_remote().await;
        self.maybe_start_target_selection_menu(channel_id).await?;
        self.inject_own_env(channel_id);
        let _ = self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestExec(command.to_string()),
        ));
        Ok(())
    }

    async fn start_terminal_recording(
        &mut self,
        channel_id: Uuid,
        metadata: SshRecordingMetadata,
    ) -> Result<()> {
        // A recording row must reference a target session. Before one exists —
        // the target-selection menu is open, or an approval gate is holding the
        // session — the request is parked and replayed on stamp, so a command
        // run through an approved gate is recorded like any other.
        let target_session_id = match &mut self.target_session {
            TargetSessionState::Awaiting { recordings, .. } => {
                recordings.push((channel_id, metadata));
                if let Some(channel_state) = self.channels.get_mut(&channel_id) {
                    channel_state.audit.await_recorder();
                }
                return Ok(());
            }
            TargetSessionState::Stamped(session) => session.id,
        };
        let required = self.services.recordings.refuses_unrecorded_sessions();
        let owner = self.recording_owner();
        let pty = self
            .channels
            .get(&channel_id)
            .and_then(|c| c.pty_size.as_ref())
            .map(|r| (r.col_width, r.row_height));
        // Dropped with the recording if that does not start.
        let exec_command = self
            .channels
            .get_mut(&channel_id)
            .and_then(|c| c.audit.take_exec_command());
        let started = async {
            // A failure to start is already reported with the pinned line.
            let recorder = match self
                .services
                .recordings
                .start_for::<TerminalRecorder, _>(&owner, &target_session_id, metadata)
                .await
            {
                Ok(recorder) => recorder,
                Err(_) if !required => None,
                Err(_) => return Err(WarpgateError::SessionNotRecorded.into()),
            };
            if let Some(recorder) = &recorder {
                let room = self.channel_inputs.memory().screen_room();
                recorder.count_screen(pty, room).await;
                // When required, the recording's first write is flushed before
                // anything of the channel reaches the target.
                let first = async {
                    if let Some((cols, rows)) = pty {
                        recorder.write_pty_resize(cols, rows).await?;
                    }
                    if let Some(command) = &exec_command {
                        recorder.write_command(command.as_bytes()).await?;
                    }
                    if required {
                        recorder.write_header().await?;
                    }
                    recordings::Result::Ok(())
                }
                .await;
                if let Err(error) = first
                    && recorder.write_failed(&error)
                {
                    return Err(error.into());
                }
            }
            // Starting the recording awaits, so the channel can be gone by
            // now — e.g. target selection failed and tore the session down.
            let Some(channel_state) = self.channels.get_mut(&channel_id) else {
                debug!(channel=%channel_id, "Recording started for a channel that is already gone");
                return Ok(vec![]);
            };
            let held = channel_state.audit.take_held_input();
            channel_state.audit.set_recorder(recorder);
            anyhow::Ok(held)
        }
        .await;
        match started {
            Ok(held) => self.release_held_input(channel_id, held).await,
            Err(error) => self.fail_on_recording_error(error).await,
        }
    }

    /// Forwards what the client sent while the channel's recording was parked,
    /// in arrival order, each piece written to the recording first. When a
    /// required recording fails, the rest is dropped with the session.
    async fn release_held_input(&mut self, channel_id: Uuid, held: Vec<HeldInput>) -> Result<()> {
        for input in held {
            let operation = match input {
                HeldInput::Data(data) => {
                    if let Some(channel_state) = self.channels.get_mut(&channel_id)
                        && let Err(error) = channel_state.record_input(&data).await
                    {
                        return self.fail_on_recording_error(error).await;
                    }
                    ChannelOperation::Data(data)
                }
                HeldInput::Eof => ChannelOperation::Eof,
            };
            let _ = self.send_command(RCCommand::Channel(channel_id, operation));
        }
        Ok(())
    }

    fn maybe_start_command_detector(&mut self, channel_id: Uuid) {
        let Some(channel_state) = self.channels.get_mut(&channel_id) else {
            return;
        };
        if !channel_state.has_pty() {
            return;
        }
        let (cols, rows) = channel_state
            .pty_size
            .as_ref()
            .map_or((80, 24), PtyRequest::screen_size);
        let room = self.channel_inputs.memory().screen_room();
        channel_state
            .audit
            .start_command_detection(cols, rows, room);
    }

    async fn _channel_x11_request(
        &mut self,
        server_channel_id: ServerChannelId,
        request: X11Request,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, "Requested X11");
        let _ = self.maybe_connect_remote().await;
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestX11(request),
        ))?;
        Ok(())
    }

    fn _channel_env_request(
        &self,
        server_channel_id: ServerChannelId,
        name: String,
        value: String,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        if is_reserved_env_name(&name) {
            // Logged without the value: the client chose it, and nothing
            // downstream should ever see it.
            warn!(channel=%channel_id, %name, "Dropping a client-sent environment variable in Warpgate's reserved WARPGATE_ namespace");
            return Ok(());
        }
        debug!(channel=%channel_id, %name, value_length=value.len(), "Environment");
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestEnv(name, value),
        ))?;
        Ok(())
    }

    /// Asks the target to set who is signed in, then the target's own `env`,
    /// on a channel about to run a shell or a command. The SSH counterpart of
    /// the HTTP proxy's identity headers.
    ///
    /// The target's `env` comes last, so an administrator's value for one of
    /// Warpgate's names wins. The requests ask for no reply: a target that does
    /// not accept a variable runs the shell or command without it.
    fn inject_own_env(&self, channel_id: Uuid) {
        let username = self
            .user_info
            .as_ref()
            .map(|user| ("WARPGATE_USERNAME", user.username.as_str()));
        let authentication_type = self
            .authentication_type
            .map(|kind| ("WARPGATE_AUTHENTICATION_TYPE", kind));
        let target_env = self
            .target_env
            .iter()
            .flatten()
            .map(|(name, value)| (name.as_str(), value.as_str()));

        for (name, value) in username
            .into_iter()
            .chain(authentication_type)
            .chain(target_env)
        {
            let _ = self.send_command(RCCommand::Channel(
                channel_id,
                ChannelOperation::RequestEnv(name.to_owned(), value.to_owned()),
            ));
        }
    }

    /// `false` when the request is refused, without reaching the target.
    pub async fn _channel_subsystem_request(
        &mut self,
        server_channel_id: ServerChannelId,
        name: String,
    ) -> Result<bool, SshClientError> {
        let channel_id = self.map_channel(server_channel_id)?;
        // A subsystem (SFTP and every other) has no recorder, so with unrecorded
        // sessions refused (and recording on) it is refused here, whatever the
        // state of the target connection: nothing dials the target for it and
        // nothing is queued for it behind an approval gate. The channel still
        // awaits its request, so its data stays dropped.
        if self.refuses_the_unrecordable().await {
            warn!(
                session=%self.id,
                channel=%channel_id,
                subsystem=?known_program(&name),
                "Refusing a subsystem request: recording is required and a subsystem cannot be recorded"
            );
            return Ok(false);
        }
        self.end_request_wait(channel_id);
        info!(channel=%channel_id, "Requesting subsystem {}", known_program(&name));
        let _ = self.maybe_connect_remote().await;
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestSubsystem(name),
        ))?;
        Ok(true)
    }

    /// Whether recording is switched on in the settings. An unreadable setting
    /// counts as on, so a required recording is never skipped on a read error.
    async fn recordings_enabled(&self) -> bool {
        self.services.recordings.enabled().await.unwrap_or(true)
    }

    /// X11 and agent forwarding have no recorder, so with unrecorded sessions
    /// refused (and recording on) they are refused: the request is not passed to
    /// the target, and a channel the target opens for either is closed before it
    /// reaches the client. OpenSSH's client goes on without the forwarding.
    async fn refuses_unrecordable_forwarding(&self, kind: &str) -> bool {
        let refused = self.refuses_the_unrecordable().await;
        if refused {
            info!(%kind, "Refusing forwarding: it cannot be recorded");
        }
        refused
    }

    /// Whether a request that has no recorder at all is refused: unrecorded
    /// sessions are refused and recording is switched on.
    async fn refuses_the_unrecordable(&self) -> bool {
        self.services.recordings.refuses_unrecorded_sessions() && self.recordings_enabled().await
    }

    /// The channel's shell, exec or subsystem request has arrived: what it carries
    /// from now on is recorded.
    fn end_request_wait(&mut self, channel_id: Uuid) {
        if let Some(channel_state) = self.channels.get_mut(&channel_id) {
            channel_state.request_made();
        }
    }

    async fn _data(&mut self, server_channel_id: ServerChannelId, data: Bytes) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%server_channel_id.0, length=data.len(), "Data");
        // Once closed for its recording, nothing more reaches the target, whatever
        // is still queued ahead of the disconnect: the failed recorder is gone, so
        // this data would otherwise pass unrecorded.
        if self.recording_refused || self.takes_terminal_input(channel_id, &data).await? {
            return Ok(());
        }
        self.data_for_target(channel_id, data).await
    }

    /// Looks at the client's input for what is meant for Warpgate itself:
    /// Ctrl-C while there is no target yet, keys for the target menu, and the
    /// answer to a question. Returns whether that was all it was for.
    async fn takes_terminal_input(&mut self, channel_id: Uuid, data: &Bytes) -> Result<bool> {
        let has_pty = self.channels.get(&channel_id).is_some_and(Channel::has_pty);
        // Only a terminal turns Ctrl-C into a 0x03 byte. On a forwarded
        // connection it's payload — RDP's first packet starts with 0x03, and
        // with `ssh -N` it arrives while the target is still connecting (#2658).
        if has_pty
            && (
                // aborting connection
                self.rc_state == RCState::Connecting
                // aborting admin approval wait
                || matches!(self.target, TargetSelection::AwaitingApproval)
            )
            && data.first() == Some(&3)
        {
            info!(channel=%channel_id, "User requested connection abort (Ctrl-C)");
            let was_held = matches!(self.target, TargetSelection::AwaitingApproval);
            if was_held {
                self.target = TargetSelection::None;
            }
            self.disconnect_token.cancel();
            self.request_disconnect();
            if was_held {
                self.emit_service_message("Session closed")?;
                self.disconnect_server().await;
            }
            return Ok(true);
        }

        // Decided before the event below is published; see
        // `host_key_prompt_consumes_input`.
        let consumed_by_host_key_prompt =
            host_key_prompt_consumes_input(has_pty, &self.host_key_trust_prompt_active);

        if has_pty {
            // A copy, not a clone: `data` holds its share of the channel's input
            // budget until dropped, and an idle event subscriber must not keep
            // that share.
            let keys = match &mut self.menu {
                Some(menu) => menu.keys(data),
                None => Bytes::copy_from_slice(data.get(..MAX_MENU_INPUT).unwrap_or(data)),
            };
            if !keys.is_empty() {
                let _ = self
                    .event_sender
                    .try_send_once(Event::ConsoleInput(keys))
                    .await;
            }

            // While a host-key trust prompt is waiting for 'y'/'n', do not forward
            // PTY input to the target channel. Otherwise the prompt-reply byte is
            // queued on the target channel and replays into the shell once the
            // target session opens. Note this runs ahead of the deliberate
            // early-stdin forward below (#2065) — that path exists for exec/scp
            // payloads, which never carry a PTY.
            if consumed_by_host_key_prompt {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether data on `channel_id` is dropped because the channel has had no
    /// shell, exec or subsystem request yet: it has no recording to go to. With
    /// unrecorded sessions refused, neither side's data passes, as with OpenSSH's
    /// server for the client's. One line is logged for each channel and side.
    fn drops_before_request(&mut self, channel_id: Uuid, from: &'static str) -> bool {
        if !self.services.recordings.refuses_unrecorded_sessions() {
            return false;
        }
        let Some(channel) = self
            .channels
            .get_mut(&channel_id)
            .filter(|channel| channel.awaits_request())
        else {
            return false;
        };
        if channel.first_drop_before_request(from) {
            warn!(channel=%channel_id, %from, "Dropping data sent before the channel's request: it cannot be recorded");
        }
        true
    }

    /// Passes the client's input on to the target, or holds it for its
    /// recording.
    async fn data_for_target(&mut self, channel_id: Uuid, data: Bytes) -> Result<()> {
        if self.recording_refused {
            return Ok(());
        }
        // While the target selection menu is open, keystrokes drive the menu
        // (`takes_terminal_input`) and there's no target to forward them to.
        // Otherwise forward the data even before the target connection is
        // established: the remote client buffers channel operations and
        // replays them in order once connected, so early stdin (e.g. rsync,
        // scp or Ansible pipelining payloads sent right after the exec
        // request) must not be dropped (#2065).
        if matches!(self.target, TargetSelection::Menu) {
            return Ok(());
        }

        // The target's session channel is already open, and some servers hand
        // data sent before the request to the command's stdin.
        if self.drops_before_request(channel_id, "client") {
            return Ok(());
        }

        // The channel's recording is parked behind an approval gate: the input is
        // held, not dropped (#2065), and is recorded and forwarded once that
        // recording has started (see `release_held_input`). It keeps its share of
        // the channel's input budget until then.
        if let Some(channel_state) = self.channels.get_mut(&channel_id) {
            if channel_state.audit.holds_input() {
                channel_state.audit.hold_input(HeldInput::Data(data));
                return Ok(());
            }
            if let Err(error) = channel_state.record_input(&data).await {
                return self.fail_on_recording_error(error).await;
            }
        }

        let _ = self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Data(data)));
        Ok(())
    }

    fn _extended_data(
        &self,
        server_channel_id: ServerChannelId,
        code: u32,
        data: Bytes,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%server_channel_id.0, length=data.len(), "Data");
        // The client's extended data (stdin on another stream) has no recording
        // stream, so it is not forwarded when a recording is required; nor is
        // anything once the session is closed for its recording.
        if self.recording_refused || self.services.recordings.refuses_unrecorded_sessions() {
            return Ok(());
        }
        let _ = self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::ExtendedData { ext: code, data },
        ));
        Ok(())
    }

    async fn _tcpip_forward(&mut self, address: String, port: u32, reply: oneshot::Sender<bool>) {
        info!(%address, %port, "Remote port forwarding requested");
        let _ = self.maybe_connect_remote().await;
        self.forward_request(RCCommand::ForwardTCPIP(address, port), reply);
    }

    pub fn _cancel_tcpip_forward(&self, address: String, port: u32, reply: oneshot::Sender<bool>) {
        info!(%address, %port, "Remote port forwarding cancelled");
        self.forward_request(RCCommand::CancelTCPIPForward(address, port), reply);
    }

    async fn _streamlocal_forward(&mut self, socket_path: String, reply: oneshot::Sender<bool>) {
        info!(%socket_path, "Remote UNIX socket forwarding requested");
        let _ = self.maybe_connect_remote().await;
        self.forward_request(RCCommand::StreamlocalForward(socket_path), reply);
    }

    pub fn _cancel_streamlocal_forward(&self, socket_path: String, reply: oneshot::Sender<bool>) {
        info!(%socket_path, "Remote UNIX socket forwarding cancelled");
        self.forward_request(RCCommand::CancelStreamlocalForward(socket_path), reply);
    }

    /// `reply` receives whether the target accepted the request
    fn forward_request(&self, command: RCCommand, reply: oneshot::Sender<bool>) {
        self.send_command_with_reply(command, move |result| async move {
            if let Err(error) = &result {
                warn!(?error, "Target refused a forwarding request");
            }
            let _ = reply.send(result.is_ok());
        });
    }

    fn _agent_forward(&self, server_channel_id: ServerChannelId) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, "Requested Agent Forwarding");
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::AgentForward,
        ))?;
        Ok(())
    }

    async fn _auth_publickey_offer(
        &mut self,
        ssh_username: Secret<String>,
        key: PublicKey,
    ) -> russh::server::Auth {
        let selector: AuthSelector = ssh_username.expose_secret().into();

        info!(
            "Client offers public key auth as {selector:?} with key {}",
            key.public_key_base64()
        );
        self.note_probe(&selector, "public_key");

        if !self.allowed_auth_methods.contains(&MethodKind::PublicKey) {
            warn!("Client attempted public key auth even though it was not advertised");
            return russh::server::Auth::reject();
        }

        // The signature step spends the ticket. Any key passes the offer
        if matches!(selector, AuthSelector::Ticket { .. }) {
            return russh::server::Auth::Accept;
        }

        // Blocked IPs, locked users and IPs outside the user's ranges are
        // rejected here, before the key lookup can tell them anything
        let auth_result = match self.try_auth_lazy(&selector, None).await {
            Ok(AuthResult::Rejected) | Err(_) => return russh::server::Auth::reject(),
            Ok(auth_result) => auth_result,
        };

        if matches!(self.try_validate_public_key_offer(&key).await, Ok(true)) {
            return russh::server::Auth::Accept;
        }

        match auth_result {
            AuthResult::Need(kinds) => russh::server::Auth::Reject {
                proceed_with_methods: Some(self.get_remaining_auth_methods(kinds)),
                partial_success: false,
            },
            _ => russh::server::Auth::reject(),
        }
    }

    async fn _auth_publickey(
        &mut self,
        ssh_username: Secret<String>,
        key: PublicKey,
    ) -> russh::server::Auth {
        let selector: AuthSelector = ssh_username.expose_secret().into();

        info!(
            "Public key auth as {selector:?} with key {}",
            key.public_key_base64()
        );
        self.note_probe(&selector, "public_key");

        if !self.allowed_auth_methods.contains(&MethodKind::PublicKey) {
            warn!("Client attempted public key auth even though it was not advertised");
            return russh::server::Auth::reject();
        }

        let key = Some(AuthCredential::PublicKey {
            kind: key.algorithm(),
            public_key_bytes: Bytes::from(key.public_key_bytes()),
        });

        let result = self.try_auth_lazy(&selector, key.clone()).await;

        match result {
            Ok(AuthResult::Accepted { .. }) => {
                // Update last_used timestamp
                if let Err(err) = self
                    .services
                    .config_provider
                    .update_public_key_last_used(key.clone())
                    .await
                {
                    warn!(?err, "Failed to update last_used for public key");
                }
                russh::server::Auth::Accept
            }
            Ok(AuthResult::Rejected) => {
                reject_with_allowed_auth_methods(self.allowed_auth_methods.clone())
            }
            // Need = required minus valid, so the publickey was accepted unless it is
            // still needed; say so (RFC 4252 §5.1), or clients that only continue
            // on partial success give up.
            Ok(AuthResult::Need(kinds)) => russh::server::Auth::Reject {
                partial_success: !kinds.contains(&CredentialKind::PublicKey),
                proceed_with_methods: Some(self.get_remaining_auth_methods(kinds)),
            },
            Err(error) => {
                error!(?error, "Failed to verify credentials");
                russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }
            }
        }
    }

    async fn _auth_password(
        &mut self,
        ssh_username: Secret<String>,
        password: Secret<String>,
    ) -> russh::server::Auth {
        let selector: AuthSelector = ssh_username.expose_secret().into();
        info!("Password auth as {selector:?}");
        self.note_probe(&selector, "password");

        if !self.allowed_auth_methods.contains(&MethodKind::Password) {
            warn!("Client attempted password auth even though it was not advertised");
            if let AuthSelector::User { username, .. } = &selector {
                self.record_failed_login_attempt(username, "password").await;
            }
            return russh::server::Auth::reject();
        }

        let result = self
            .try_auth_lazy(&selector, Some(AuthCredential::Password(password)))
            .await;

        match result {
            Ok(AuthResult::Accepted { .. }) => russh::server::Auth::Accept,
            Ok(AuthResult::Rejected) => russh::server::Auth::reject(),
            // Need = required minus valid, so the password was accepted unless it is
            // still needed; say so (RFC 4252 §5.1), or clients that only continue
            // on partial success give up.
            Ok(AuthResult::Need(kinds)) => russh::server::Auth::Reject {
                partial_success: !kinds.contains(&CredentialKind::Password),
                proceed_with_methods: Some(self.get_remaining_auth_methods(kinds)),
            },
            Err(error) => {
                error!(?error, "Failed to verify credentials");
                russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }
            }
        }
    }

    async fn _auth_keyboard_interactive(
        &mut self,
        ssh_username: Secret<String>,
        responses: Vec<Secret<String>>,
    ) -> Result<russh::server::Auth> {
        let selector: AuthSelector = ssh_username.expose_secret().into();
        info!("Keyboard-interactive auth as {:?}", selector);
        self.note_probe(&selector, "keyboard_interactive");

        if !self
            .allowed_auth_methods
            .contains(&MethodKind::KeyboardInteractive)
        {
            warn!("Client attempted keyboard-interactive auth even though it was not advertised");
            return Ok(russh::server::Auth::reject());
        }

        let keyboard_interactive_state = self.keyboard_interactive_state.take();
        let maybe_otp_cred = if keyboard_interactive_state
            .as_ref()
            .is_some_and(|s| s.otp_prompt_sent)
        {
            responses.into_iter().next().map(AuthCredential::Otp)
        } else {
            None
        };
        // Destructure the taken struct exactly once and move its carried fields
        // forward, so an in-flight wait's broadcast receiver is not dropped at
        // the start of every round.
        let mut next_pending = keyboard_interactive_state
            .map_or_else(PendingKeyboardInteractiveAuth::fresh, carry_forward);

        Ok(match self.try_auth_lazy(&selector, maybe_otp_cred).await {
            Ok(AuthResult::Accepted { .. }) => russh::server::Auth::Accept,
            Ok(AuthResult::Rejected) => russh::server::Auth::reject(),
            Ok(AuthResult::Need(kinds)) => {
                let mut auth_name = "Warpgate authentication".to_string();
                let mut auth_instructions = String::new();
                let mut auth_prompts = vec![];

                // Cloned, not borrowed: everything the round needs afterwards
                // wants `&mut self`, so no borrow of `self` may outlive this
                // point.
                let Some((auth_state, _)) = self.auth_state.clone() else {
                    return Ok(russh::server::Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    });
                };

                if kinds.contains(&CredentialKind::Totp) {
                    next_pending.otp_prompt_sent = true;
                    auth_name = "Two-factor authentication".into();
                    auth_prompts.push(("One-time password: ".into(), true));
                }

                if kinds.contains(&CredentialKind::WebUserApproval) {
                    auth_state.lock().await.awaiting_web_approval(*TIMEOUT);

                    if let Some(auth) = self
                        .refuse_uncounted_approval(&auth_state, &mut next_pending)
                        .await
                    {
                        return Ok(auth);
                    }
                    // Two implementations, selected at configuration level.
                    // Within a connection there is no fallback: auto-continue
                    // never degrades to a manual prompt mid-flight, because a
                    // rarely-exercised degrade branch rots undetected.
                    let auto_continue = self
                        .services
                        .config
                        .lock()
                        .await
                        .store
                        .ssh
                        .web_auth_auto_continue;

                    let outcome = if auto_continue {
                        self.web_approval_round_auto(
                            &auth_state,
                            &selector,
                            &kinds,
                            &mut auth_name,
                            &mut auth_instructions,
                            &mut auth_prompts,
                            &mut next_pending,
                        )
                        .await?
                    } else {
                        self.web_approval_round_manual(
                            &auth_state,
                            &mut auth_instructions,
                            &mut auth_prompts,
                        )
                        .await
                    };

                    if let WebApprovalRoundOutcome::Return(auth) = outcome {
                        return Ok(auth);
                    }
                }

                if auth_prompts.is_empty() {
                    russh::server::Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    }
                } else {
                    self.keyboard_interactive_state = Some(next_pending);
                    russh::server::Auth::Partial {
                        name: auth_name.into(),
                        instructions: auth_instructions.into(),
                        prompts: auth_prompts.into(),
                    }
                }
            }
            Err(error) => {
                error!(?error, "Failed to verify credentials");
                russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }
            }
        })
    }

    /// Auto-continue web-approval round (`ssh.web_auth_auto_continue` on).
    ///
    /// Each round is one keyboard-interactive exchange. RFC 4256 §3.2 permits
    /// `num-prompts == 0` and §3.4 *requires* the client to answer with a
    /// zero-response message, so the client auto-acknowledges with no user
    /// interaction and hands the server a fresh round to work with. That is the
    /// whole point of this path: an AI agent or any other non-interactive SSH
    /// client never has to answer a `Press Enter when done: ` prompt.
    ///
    /// The four blocks below are mutually exclusive and each ends in a return.
    /// Read as sequential `if`s instead, the TOTP-plus-web case would fall out
    /// of the TOTP block into the new-wait test, find a matching wait and emit a
    /// zero-prompt round *instead of* the OTP prompt — so those users could
    /// never log in at all.
    #[allow(clippy::too_many_arguments)]
    async fn web_approval_round_auto(
        &mut self,
        auth_state: &Arc<Mutex<AuthState>>,
        selector: &AuthSelector,
        kinds: &HashSet<CredentialKind>,
        auth_name: &mut String,
        auth_instructions: &mut String,
        auth_prompts: &mut Vec<(Cow<'static, str>, bool)>,
        next_pending: &mut PendingKeyboardInteractiveAuth,
    ) -> Result<WebApprovalRoundOutcome> {
        let pending_wait = next_pending.web_approval_wait.take();
        // Copied out so no `AuthState` guard is alive past this statement.
        let identification_string = auth_state.lock().await.identification_string().to_owned();
        let totp_outstanding = kinds.contains(&CredentialKind::Totp);

        // Charged on wait *creation*, never per round: a per-round increment
        // against a cap of 3 would reject real users after roughly 30 s, make the
        // configured budget unreachable and turn the farewell path into dead
        // code. Charged here, ahead of every block that creates one, so the cap
        // counts waits regardless of which block created them — and ahead of
        // `subscribe()` and any auth-state allocation, so a capped client stops
        // allocating. The count lives on `ServerSession`, so a client alternating
        // usernames to force the discard path below inherits it rather than
        // resetting it.
        if round_creates_wait(
            pending_wait.as_ref(),
            &identification_string,
            totp_outstanding,
        ) {
            let (used, capped) = bump_waits(self.web_auth_waits_used);
            self.web_auth_waits_used = used;
            if capped {
                warn!(
                    waits_used = used,
                    "Too many browser-approval waits on this connection"
                );
                // Deliberately no `self.auth_state = None`: keeping
                // `get_auth_state`'s memoization means a capped client stops
                // allocating auth states, each of which the store retains for
                // ten minutes.
                return Ok(WebApprovalRoundOutcome::Return(
                    russh::server::Auth::reject(),
                ));
            }
        }

        // 1. The not-confirmed message went out last round. Reject now, on the
        //    client's automatic empty response. Emitting no `Partial` is what
        //    stops this looping.
        if pending_wait.as_ref().is_some_and(|wait| wait.farewell) {
            return Ok(WebApprovalRoundOutcome::Return(
                russh::server::Auth::reject(),
            ));
        }

        // 2. TOTP is still outstanding, so this round keeps today's shape: the
        //    OTP prompt the caller queued, plus the URL in the instructions.
        //    Owned here rather than delegated to the manual round, because
        //    delegating would mean `subscribe()` never happens.
        if totp_outstanding {
            // The budget for this wait was charged above.
            // Subscribed on the state itself: at v0.28.6 the change signal lives
            // on `AuthState`, not in a store-wide map, and sends happen under
            // the state's own lock — so subscribing here cannot miss a
            // transition and no signal entry is left behind to be vacuumed.
            let receiver = auth_state.lock().await.subscribe();
            let instructions = self.web_auth_instructions(auth_state).await;

            auth_instructions.push_str(&instructions);
            next_pending.web_approval_wait = Some(WebApprovalWait {
                receiver: Some(receiver),
                identification_string: identification_string.clone(),
                // Left unset: the budget starts at the first zero-prompt round,
                // so time spent typing the OTP does not eat it.
                deadline: None,
                round: 1,
                // This round printed the URL, so the first zero-prompt round
                // must suppress it or it goes out twice.
                url_shown: true,
                farewell: false,
            });

            return Ok(self.emit_round(
                std::mem::take(auth_name),
                std::mem::take(auth_instructions),
                std::mem::take(auth_prompts),
                next_pending,
            ));
        }

        // 3. No wait yet, or the carried one belongs to a different principal —
        //    `get_auth_state` mints a new `AuthState` when the username changes,
        //    while the carried receiver still points at the old channel. The
        //    mismatched wait is dropped here and a new one starts at round 1.
        let Some(mut wait) = wait_for_state(pending_wait, &identification_string) else {
            // The budget for this wait was charged above.
            let receiver = auth_state.lock().await.subscribe();
            let instructions = self.web_auth_instructions(auth_state).await;

            auth_instructions.push_str(&instructions);
            next_pending.web_approval_wait = Some(WebApprovalWait {
                receiver: Some(receiver),
                identification_string,
                deadline: None,
                round: 1,
                url_shown: true,
                farewell: false,
            });

            return Ok(self.emit_round(
                std::mem::take(auth_name),
                std::mem::take(auth_instructions),
                // Zero prompts, and returning the reply from here is what keeps
                // it away from the caller's `auth_prompts.is_empty()` branch,
                // which rejects.
                std::mem::take(auth_prompts),
                next_pending,
            ));
        };

        // 4. Rounds 2..N: wait for the approval, then re-evaluate.
        //
        //    Nothing may be held across the wait — no mutex guard and no borrow
        //    of `self`. Awaiting inside the `AuthState` guard would block the
        //    browser's approve POST on the very lock this round is waiting for,
        //    and because the approve path takes the global `auth_state_store`
        //    lock while reaching for the per-state lock, one waiting SSH session
        //    would freeze SSH, HTTP, MySQL and Postgres auth gateway-wide.
        let web_auth_wait_timeout = self
            .services
            .config
            .lock()
            .await
            .store
            .ssh
            .web_auth_wait_timeout;

        let deadline = wait
            .deadline
            .unwrap_or_else(|| Instant::now() + web_auth_wait_timeout);
        wait.deadline = Some(deadline);

        // Clamped so a round never overruns the budget.
        let sleep_for =
            WEB_AUTH_POLL_CADENCE.min(deadline.saturating_duration_since(Instant::now()));

        // The signal is only an early-wake optimisation — the auth state is the
        // source of truth. A lost signal costs at most one round of latency,
        // never a hang and never a wrong verdict.
        match wait.receiver.as_mut() {
            Some(receiver) => {
                tokio::select! {
                    signal = receiver.recv() => {
                        if matches!(signal, Err(broadcast::error::RecvError::Closed)) {
                            // A closed receiver returns instantly from `select!`
                            // on every later round — spinning rounds at client
                            // RTT. Drop it and fall through to a plain clamped
                            // sleep. Nothing is lost: broadcast delivers a
                            // buffered value before reporting `Closed`, and the
                            // verdict below reads the state regardless.
                            // `Lagged` deliberately falls through instead: it
                            // means a transition was missed, and re-verifying is
                            // exactly the right response.
                            wait.receiver = None;
                        }
                    }
                    () = tokio::time::sleep(sleep_for) => {}
                }
            }
            None => tokio::time::sleep(sleep_for).await,
        }

        // Authoritative. The completion signal fires on a browser *rejection*
        // too, so being woken is not evidence of approval — only this verdict
        // can accept. Re-running the real path also keeps the `last_sso_at`
        // stamp exactly as it is today.
        let verdict = self.try_auth_lazy(selector, None).await?;

        if matches!(verdict, AuthResult::Need(_))
            && let Some(auth) = self
                .refuse_uncounted_approval(auth_state, next_pending)
                .await
        {
            return Ok(WebApprovalRoundOutcome::Return(auth));
        }

        match next_web_auth_step(Instant::now(), Some(deadline), wait.url_shown, &verdict) {
            WebAuthStep::Accept => Ok(WebApprovalRoundOutcome::Return(russh::server::Auth::Accept)),
            WebAuthStep::Reject { message: None } => Ok(WebApprovalRoundOutcome::Return(
                russh::server::Auth::reject(),
            )),
            WebAuthStep::Reject {
                message: Some(message),
            } => {
                // Two rounds, because `Auth::Reject` has no text field: the
                // message travels in a final zero-prompt `Partial` and block 1
                // rejects the client's automatic empty response.
                wait.farewell = true;
                next_pending.web_approval_wait = Some(wait);
                Ok(self.emit_round(String::new(), message, vec![], next_pending))
            }
            WebAuthStep::PollAgain { include_url } => {
                let instructions = if include_url {
                    self.web_auth_instructions(auth_state).await
                } else {
                    // Empty name and instructions: OpenSSH prints neither when
                    // they are empty, while PuTTY and Paramiko print the
                    // instruction field on *every* round — so a repeated URL
                    // would be printed once per round.
                    String::new()
                };
                wait.round = wait.round.saturating_add(1);
                wait.url_shown = true;
                next_pending.web_approval_wait = Some(wait);
                Ok(self.emit_round(String::new(), instructions, vec![], next_pending))
            }
        }
    }

    /// Ends a login whose browser approval came but did not count for the
    /// step-up: says why in a zero-prompt round, then refuses it. `None` when
    /// there is no such approval and the login goes on as usual.
    ///
    /// The refusal changes no verdict: it is asked only after the step-up gate
    /// has asked for another approval, which this request can no longer get.
    async fn refuse_uncounted_approval(
        &mut self,
        auth_state: &Arc<Mutex<AuthState>>,
        next_pending: &mut PendingKeyboardInteractiveAuth,
    ) -> Option<russh::server::Auth> {
        let state_key = {
            let state = auth_state.lock().await;
            if !state.web_approval_did_not_count() {
                return None;
            }
            state.identification_string().to_owned()
        };
        // Once per login: a client may start over after the refusal.
        if self.uncounted_approval_told.as_ref() == Some(&state_key) {
            return Some(russh::server::Auth::reject());
        }
        info!("Browser approval does not count for SSH step-up: no recent SSO sign-in");
        self.uncounted_approval_told = Some(state_key);
        match self.emit_round(
            String::new(),
            WEB_AUTH_DID_NOT_COUNT_MESSAGE.to_owned(),
            vec![],
            next_pending,
        ) {
            WebApprovalRoundOutcome::Return(auth) => Some(auth),
            WebApprovalRoundOutcome::Continue => None,
        }
    }

    /// Build the browser-approval instructions block, with the login URL when
    /// one can be constructed.
    ///
    /// Every guard it takes is released before it returns, so it is safe to call
    /// on either side of a round wait — but never during one.
    async fn web_auth_instructions(&self, auth_state: &Arc<Mutex<AuthState>>) -> String {
        let identification_string = auth_state.lock().await.identification_string().to_owned();

        let ext_url = construct_control_plane_url(&*self.services.config.lock().await)
            .await
            .inspect_err(|error| {
                warn!(?error, "Failed to construct external URL");
            })
            .ok();

        let auth_state = auth_state.lock().await;
        let login_url = ext_url.map(|ext_url| auth_state.construct_web_approval_url(ext_url));

        format_web_auth_instructions(login_url, &identification_string)
    }

    /// Store the pending state for the next round and emit the `Partial` that
    /// carries it.
    fn emit_round(
        &mut self,
        name: String,
        instructions: String,
        prompts: Vec<(Cow<'static, str>, bool)>,
        next_pending: &mut PendingKeyboardInteractiveAuth,
    ) -> WebApprovalRoundOutcome {
        self.keyboard_interactive_state = Some(std::mem::replace(
            next_pending,
            PendingKeyboardInteractiveAuth::fresh(),
        ));
        WebApprovalRoundOutcome::Return(russh::server::Auth::Partial {
            name: name.into(),
            instructions: instructions.into(),
            prompts: prompts.into(),
        })
    }

    /// Today's Press-Enter web-approval round, behaviour unchanged.
    ///
    /// `subscribe()` is deliberately never called on this path: doing so would
    /// create a `completion_signals` entry on every stale-pubkey login, which
    /// lives until `complete()` or `vacuum()` — a behavioural delta from today.
    async fn web_approval_round_manual(
        &mut self,
        auth_state: &Arc<Mutex<AuthState>>,
        auth_instructions: &mut String,
        auth_prompts: &mut Vec<(Cow<'static, str>, bool)>,
    ) -> WebApprovalRoundOutcome {
        // Charged first, so a capped client stops doing auth-state work. This
        // is the same per-connection budget the auto path charges — see
        // `MAX_WEB_AUTH_WAITS`.
        let is_retry = self.web_auth_waits_used > 0;
        let (used, capped) = bump_waits(self.web_auth_waits_used);
        self.web_auth_waits_used = used;
        if capped {
            warn!(
                waits_used = used,
                "Too many browser-approval waits on this connection"
            );
            self.auth_state = None;
            return WebApprovalRoundOutcome::Return(russh::server::Auth::reject());
        }

        let identification_string = auth_state.lock().await.identification_string().to_owned();

        let ext_url = construct_control_plane_url(&*self.services.config.lock().await)
            .await
            .inspect_err(|error| {
                warn!(?error, "Failed to construct external URL");
            })
            .ok();

        let auth_state = auth_state.lock().await;
        let login_url = ext_url.map(|ext_url| auth_state.construct_web_approval_url(ext_url));

        auth_instructions.push_str(&format_web_auth_instructions(
            login_url,
            &identification_string,
        ));
        auth_prompts.push(("Press Enter when done: ".into(), true));

        if is_retry {
            auth_instructions.push_str(WEB_AUTH_NOT_CONFIRMED_MESSAGE);
        }

        WebApprovalRoundOutcome::Continue
    }

    fn get_remaining_auth_methods(&self, kinds: HashSet<CredentialKind>) -> MethodSet {
        let mut m = MethodSet::empty();

        for cred_kind in kinds {
            let method_kind = match cred_kind {
                CredentialKind::Password => MethodKind::Password,
                CredentialKind::Totp | CredentialKind::WebUserApproval | CredentialKind::Sso => {
                    MethodKind::KeyboardInteractive
                }
                CredentialKind::PublicKey => MethodKind::PublicKey,
                CredentialKind::Certificate => {
                    // Certificate authentication is not supported for SSH protocol
                    // This credential type is primarily for Kubernetes
                    continue;
                }
            };
            if self.allowed_auth_methods.contains(&method_kind) {
                m.push(method_kind);
            }
        }

        if m.contains(&MethodKind::KeyboardInteractive) {
            // Ensure keyboard-interactive is always the last method
            m.push(MethodKind::KeyboardInteractive);
        }

        m
    }

    /// Adds nothing to the auth state, and a miss is not a failed login.
    /// Does no login protection checks. The key is looked up for the account of
    /// the current auth state
    async fn try_validate_public_key_offer(&self, key: &PublicKey) -> Result<bool> {
        let Some((state, _)) = &self.auth_state else {
            return Ok(false);
        };
        let user_id = state.lock().await.user_info().id;
        Ok(self
            .services
            .config_provider
            .validate_public_key_offer(user_id, &key.algorithm(), &key.public_key_bytes())
            .await?)
    }

    /// As try_auth_lazy is called multiple times, this memoization prevents
    /// consuming the ticket multiple times, depleting its uses.
    async fn try_auth_lazy(
        &mut self,
        selector: &AuthSelector,
        credential: Option<AuthCredential>,
    ) -> Result<AuthResult> {
        if let AuthSelector::Ticket { secret } = selector {
            if let Some(ref csta) = self.cached_successful_ticket_auth {
                // Only if the client hasn't maliciously changed the username
                // between auth attempts
                if &csta.ticket == secret {
                    return Ok(AuthResult::Accepted {
                        user_info: csta.user_info.clone(),
                    });
                }
            }

            let result = self.try_auth_eager(selector, credential).await?;
            if let AuthResult::Accepted { ref user_info } = result {
                self.cached_successful_ticket_auth = Some(CachedSuccessfulTicketAuth {
                    ticket: secret.clone(),
                    user_info: user_info.clone(),
                });
            }

            return Ok(result);
        }
        self.try_auth_eager(selector, credential).await
    }

    /// The target a sign-in is for: the one it names, else
    /// `ssh.default_target`. Empty when there is neither, which leads to the
    /// target menu.
    async fn target_or_default(&self, named: &str) -> String {
        if !named.is_empty() {
            return named.to_owned();
        }
        let config = self.services.config.lock().await;
        let default = config.store.ssh.default_target.clone().unwrap_or_default();
        if !default.is_empty() {
            info!(target = %default, "No target named, using the default SSH target");
        }
        default
    }

    /// Where a request for a target on this connection comes from.
    fn request_origin(&self) -> RequestOrigin {
        RequestOrigin {
            session_id: Some(self.id),
            client_ip: Some(self.remote_address.ip().to_string()),
        }
    }

    async fn try_auth_eager(
        &mut self,
        selector: &AuthSelector,
        credential: Option<AuthCredential>,
    ) -> Result<AuthResult> {
        let remote_ip = self.remote_address.ip();

        match selector {
            AuthSelector::User {
                username,
                target_name,
            } => {
                let resolved_target_name = self.target_or_default(target_name).await;
                let credential_type = credential.as_ref().and_then(rate_limited_credential_type);
                let state_arc = self
                    .get_auth_state(username, target_name, credential_type)
                    .await;
                let Some(state_arc) = unless_refused(state_arc)? else {
                    self.forget_refused_probe();
                    return Ok(AuthResult::Rejected);
                };
                let mut state = state_arc.lock().await;

                if let Some(credential) = credential {
                    // The fingerprint of the key the client signed with, taken
                    // before the credential is consumed.
                    let presented_fingerprint = match &credential {
                        AuthCredential::PublicKey {
                            public_key_bytes, ..
                        } => public_key_fingerprint(public_key_bytes),
                        _ => None,
                    };
                    let outcome = submit_credential(
                        &mut state,
                        credential,
                        self.services.config_provider.as_ref(),
                        &self.services.login_protection,
                    )
                    .await;
                    let Some(outcome) = unless_refused(outcome)? else {
                        self.probe = ProbeState::Settled;
                        return Ok(AuthResult::Rejected);
                    };

                    // A wrong key is not a login attempt. Clients try each of their keys
                    if outcome.is_valid() || credential_type.is_some() {
                        self.probe = ProbeState::Settled;
                    }

                    // The state is locked since the submission, so the last
                    // matched key row is the one it just matched.
                    if outcome.is_valid()
                        && let Some(fingerprint) = presented_fingerprint
                        && let Some(row_id) = state.matched_public_key_ids().last().copied()
                    {
                        self.step_up.authenticated_pubkeys.push(AuthenticatedKey {
                            row_id,
                            fingerprint,
                        });
                    }
                }

                if matches!(state.verify(), AuthResult::Need(ref kinds) if kinds.contains(&CredentialKind::WebUserApproval))
                {
                    drop(state);
                    // An explicit decision recorded for this session wins over
                    // a remembered grant, so it is pulled first.
                    self.services.apply_recorded_user_decision(&self.id).await?;
                    self.services.try_web_approval_bypass(&state_arc).await?;
                    state = state_arc.lock().await;
                }

                let user_auth_result = state.verify();

                match user_auth_result {
                    AuthResult::Accepted { user_info } => {
                        // Successful auth clears the failed-attempt counters.
                        let _ = self
                            .services
                            .login_protection
                            .clear_failed_attempts(&remote_ip, &user_info.username)
                            .await;

                        // Step-up freshness gate (per-pubkey). If the config
                        // has `step_up_interval.ssh` set and a pubkey matched,
                        // require a `WebUserApproval` handshake at most every
                        // `interval`. A real WebUserApproval already present in
                        // valid_credentials (the user just finished the web
                        // approval in the keyboard-interactive loop) satisfies
                        // the gate and lets us stamp `last_sso_at` below.
                        //
                        // The matched row comes from upstream's
                        // `StoredCredential`. Every matched row must be fresh,
                        // and a key sign-in with no matched row is stale, so
                        // we force a fresh handshake rather than silently pass.
                        //
                        // Snapshot what the gate needs and drop the AuthState
                        // guard before taking the config lock, so AuthState
                        // stays the innermost lock in this module.
                        // The same key listed twice is still one key.
                        let mut matched_pubkey_ids = state.matched_public_key_ids();
                        matched_pubkey_ids.sort_unstable();
                        matched_pubkey_ids.dedup();
                        let valid_kinds = state.valid_credential_kinds();
                        // A `WebUserApproval` that the grace-period bypass
                        // injected from a remembered approval is not proof that
                        // this attempt did an SSO handshake, so it must not
                        // satisfy the gate or move the clock below.
                        let approval_was_bypassed = state.web_approval_from_grace_bypass();
                        let approver_sso_at = state.web_approval_sso_at();
                        drop(state);

                        let step_up_config = {
                            let cfg = self.services.config.lock().await;
                            cfg.store.step_up_interval.clone()
                        };
                        let step_up_ssh = step_up_config.as_ref().and_then(|s| s.ssh);
                        // Set, with the fingerprints of the keys it was
                        // decided on, when `step_up_interval.exempt_users`
                        // lets this key sign-in skip the check below.
                        let mut exempt_fingerprints: Option<Vec<String>> = None;
                        let approval_stamp = step_up_ssh.and_then(|interval| {
                            web_approval_step_up_stamp(
                                valid_kinds.contains(&CredentialKind::WebUserApproval),
                                approval_was_bypassed,
                                approver_sso_at,
                                interval,
                                OffsetDateTime::now_utc(),
                            )
                        });
                        if let (Some(interval), Some(step_up_config)) =
                            (step_up_ssh, step_up_config.as_ref())
                        {
                            let has_stepup = approval_stamp.is_some();
                            let pubkey_used = valid_kinds.contains(&CredentialKind::PublicKey);
                            // The exemption is looked at only for a key
                            // sign-in that would otherwise face the check; it
                            // reads the user's credentials from the database
                            // and logs why it did not apply. The fingerprints
                            // it returns are kept to end the connection if a
                            // reload stops listing it or a key changes.
                            if pubkey_used && !has_stepup {
                                // Deliberate defence in depth: the exemption
                                // check re-verifies the same condition inside
                                // `presented_keys_match_rows` (step_up.rs).
                                if !presented_keys_recorded(
                                    &matched_pubkey_ids,
                                    &self.step_up.authenticated_pubkeys,
                                ) {
                                    debug!(
                                        username = %user_info.username,
                                        "step-up exemption not considered: no presented key \
                                         fingerprint recorded for a matched key"
                                    );
                                } else if let StepUpExemption::Applies(fingerprints) =
                                    ssh_step_up_exemption(
                                        &self.services.db,
                                        step_up_config,
                                        user_info.id,
                                        &user_info.username,
                                        &matched_pubkey_ids,
                                        &self.step_up.authenticated_pubkeys,
                                        &resolved_target_name,
                                    )
                                    .await?
                                {
                                    exempt_fingerprints = Some(fingerprints);
                                }
                            }
                            if pubkey_used && !has_stepup && exempt_fingerprints.is_none() {
                                // Every key the client signed in with must be
                                // fresh; no key, or a matched row without one,
                                // is stale.
                                let mut all_fresh = presented_keys_recorded(
                                    &matched_pubkey_ids,
                                    &self.step_up.authenticated_pubkeys,
                                );
                                for key in &self.step_up.authenticated_pubkeys {
                                    let last =
                                        get_pubkey_last_sso_at(&self.services.db, key).await?;
                                    all_fresh &=
                                        is_fresh(last, interval, OffsetDateTime::now_utc());
                                }
                                if !all_fresh {
                                    info!(
                                        username = %user_info.username,
                                        "SSH step-up required: pubkey last_sso_at is stale or missing"
                                    );
                                    // Flip the AuthState into step-up mode so
                                    // verify() reports Need(WebUserApproval) to
                                    // the browser approve page and to the
                                    // approval-request forwarder. Without this
                                    // the UI sees Accepted, hides the Authorize
                                    // button, and SSH keyboard-interactive loops
                                    // until the client gives up.
                                    state_arc.lock().await.require_step_up();
                                    return Ok(AuthResult::Need(
                                        [CredentialKind::WebUserApproval].into_iter().collect(),
                                    ));
                                }
                            }
                        }

                        // Re-acquire for the rest of the accept path.
                        let state = state_arc.lock().await;

                        // The state is `Accepted` here, so this yields the sealed proof.
                        let Some(identity) = AuthorizedIdentity::from_auth_state(&state) else {
                            return Ok(AuthResult::Rejected);
                        };
                        let authorization = if resolved_target_name.is_empty() {
                            None
                        } else {
                            let Some(authorization) = self
                                .services
                                .authorize_target_by_name(
                                    &identity,
                                    &resolved_target_name,
                                    self.request_origin(),
                                )
                                .await?
                            else {
                                warn!(
                                    "Target {} not authorized for user {}",
                                    resolved_target_name, username
                                );
                                return Ok(AuthResult::Rejected);
                            };
                            Some(authorization)
                        };
                        // Refused when the user was removed, or their allowed
                        // ranges changed to leave this address out, while the
                        // sign-in was in progress.
                        match self
                            .admit_user_sign_in(identity, user_info.clone(), authorization)
                            .await
                        {
                            Err(WarpgateError::UserNoLongerAdmitted) => {
                                return Ok(AuthResult::Rejected);
                            }
                            admitted => admitted?,
                        }
                        self.authentication_type = Some("user");

                        // Every key login is tracked, so step-up switched on
                        // later still applies; the check does nothing while
                        // step-up is off.
                        if let Some(fingerprints) = exempt_fingerprints {
                            info!(
                                session = %self.id,
                                remote_ip = %self.remote_address.ip(),
                                username = %user_info.username,
                                key_fingerprint = %fingerprints.join(","),
                                target = %if resolved_target_name.is_empty() {
                                    "unknown"
                                } else {
                                    resolved_target_name.as_str()
                                },
                                "SSH sign-in allowed by step-up exemption"
                            );
                            self.step_up.track_exemption(ExemptGrant {
                                username: user_info.username.clone(),
                                user_id: user_info.id,
                                pubkey_ids: matched_pubkey_ids.clone(),
                                fingerprints,
                                target: resolved_target_name.clone(),
                                granted_at: Instant::now(),
                            });
                        } else if valid_kinds.contains(&CredentialKind::PublicKey) {
                            self.step_up.track_keys(&matched_pubkey_ids);
                        }

                        // Stamp last_sso_at on the rows of the presented keys only when
                        // this accept was itself gated on a step-up - i.e. a
                        // real WebUserApproval was presented alongside the
                        // pubkey. Accepts that bypass the gate (step-up
                        // disabled, or still within a fresh window) must NOT
                        // refresh the clock, else the window gets silently
                        // extended on every reconnect and step-up never fires.
                        // That includes an approval injected by the web-approval
                        // grace period: it was granted for an earlier attempt.
                        if let Some(stamp) = approval_stamp {
                            for key in &self.step_up.authenticated_pubkeys {
                                if let Err(error) =
                                    update_pubkey_last_sso_at(&self.services.db, key, stamp).await
                                {
                                    warn!(
                                        %error,
                                        pubkey_id = %key.row_id,
                                        username = %user_info.username,
                                        "Failed to stamp pubkey last_sso_at"
                                    );
                                }
                            }
                        }

                        Ok(AuthResult::Accepted { user_info })
                    }
                    x => Ok(x),
                }
            }
            AuthSelector::Ticket { secret } => {
                let Some(ticket) = validate_ticket(
                    &self.services.db,
                    &self.services.login_protection,
                    secret,
                    Some(remote_ip),
                    crate::PROTOCOL_NAME,
                    &self.services.post_quantum_policy().await?,
                )
                .await?
                else {
                    return Ok(AuthResult::Rejected);
                };
                let user_info = ticket.user_info().clone();
                let holder = MemoryHolder::Ticket(ticket.id(), user_info.id);
                // Asked before the ticket's use is spent: a connection that is
                // closed for want of room must not use it up.
                let accepted = if NODE_MEMORY
                    .of(holder, &user_info.username)
                    .has_room(CONNECTION_COST)
                {
                    let Some(authorization) = ticket.spend(&self.services.db).await? else {
                        return Ok(AuthResult::Rejected);
                    };
                    info!(
                        "Authorized for {} with a ticket",
                        authorization.target().name
                    );
                    // The use is spent now, so a sign-in refused here has used
                    // one up. That is accepted: it only happens while the user
                    // is being changed, or another connection took the room in
                    // this moment.
                    self._auth_accept(user_info.clone(), Some(authorization))
                        .await
                } else {
                    self.accept_without_room(user_info.clone()).await
                };
                match accepted {
                    Err(WarpgateError::UserNoLongerAdmitted) => {
                        return Ok(AuthResult::Rejected);
                    }
                    accepted => accepted?,
                }
                self.authentication_type = Some("ticket");

                Ok(AuthResult::Accepted { user_info })
            }
        }
    }

    /// Signs in a connection there is no room for: nothing is started for it,
    /// and it is told why when it is closed.
    async fn accept_without_room(
        &mut self,
        user_info: AuthStateUserInfo,
    ) -> Result<(), WarpgateError> {
        self.server_handle
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await?;
        self.user_info = Some(user_info);
        self.no_room = true;
        Ok(())
    }

    /// Completes a user's sign-in at the connection's handle, then records the
    /// identity the target menu authorizes against. Any error, a refusal or
    /// not, leaves the identity unset.
    async fn admit_user_sign_in(
        &mut self,
        identity: AuthorizedIdentity,
        user_info: AuthStateUserInfo,
        authorization: Option<TargetAuthorization>,
    ) -> Result<(), WarpgateError> {
        self._auth_accept(user_info, authorization).await?;
        self.authorized_identity = Some(identity);
        Ok(())
    }

    async fn _auth_accept(
        &mut self,
        user_info: AuthStateUserInfo,
        authorization: Option<TargetAuthorization>,
    ) -> Result<(), WarpgateError> {
        // The session's user is set only once the handle has admitted the
        // sign-in.
        self.server_handle
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await?;
        // Before the client is told, and so before it can open a channel. A
        // ticket counts for the user it stands for, who may have made it.
        let ticket = authorization
            .as_ref()
            .and_then(TargetAuthorization::ticket_id);
        let holder = MemoryHolder::new(user_info.id, ticket);
        let counted = self
            .channel_inputs
            .memory()
            .count_for(NODE_MEMORY.of(holder, &user_info.username));
        self.user_info = Some(user_info);
        if !counted {
            // Nothing is started for it.
            self.no_room = true;
            return Ok(());
        }

        let Some(authorization) = authorization else {
            self.target = TargetSelection::Menu;
            return Ok(());
        };

        // The authorization already carries the resolved target; all that's left is
        // that it be reachable over SSH.
        let target_name = authorization.target().name.clone();
        let Ok(authorization) = authorization.narrow::<TargetSSHOptions>() else {
            self.target = TargetSelection::NotFound(target_name);
            warn!("Selected target is not an SSH target");
            return Ok(());
        };

        let started = self
            .server_handle
            .lock()
            .await
            .start_target_session(authorization)
            .await?;
        match started {
            TargetSessionStart::Started(admitted) => {
                self.stamp_approved_target(admitted).await?;
            }
            TargetSessionStart::NeedsApproval(authorization) => {
                self.target = TargetSelection::PendingApproval(authorization);
            }
        }
        Ok(())
    }

    fn _channel_close(&mut self, server_channel_id: ServerChannelId) -> Result<()> {
        if self.rc_state == RCState::Disconnected || self.session_handle.is_none() {
            debug!(channel=%server_channel_id.0, "Ignoring close after backend shutdown");
            return Ok(());
        }

        let Ok(channel_id) = self.map_channel(server_channel_id) else {
            debug!(channel=%server_channel_id.0, "Channel already closed");
            return Ok(());
        };
        debug!(channel=%channel_id, "Closing channel");
        let shows_menu = |c: &Channel| c.has_pty() && c.server_id() != Some(server_channel_id);
        if !self.channels.values().any(shows_menu) {
            self.end_target_selection_menu();
        }
        // A channel closed before its parked recording started leaves nothing
        // behind: no recording is started for it when the gate opens, and the
        // input held for it goes with the channel.
        if let TargetSessionState::Awaiting { recordings, .. } = &mut self.target_session {
            recordings.retain(|(parked, _)| *parked != channel_id);
        }
        self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Close))?;
        self.channels.close(channel_id);
        Ok(())
    }

    /// The channel's input was refused (the client went past its window or
    /// its queue). Ends the channel at the target without waiting for the
    /// input queued before it; the target-side close that follows closes the
    /// client's channel the usual way.
    fn _channel_input_refused(&mut self, server_channel_id: ServerChannelId) {
        if self.rc_state == RCState::Disconnected || self.session_handle.is_none() {
            return;
        }
        let Ok(channel_id) = self.map_channel(server_channel_id) else {
            debug!(channel=%server_channel_id.0, "Refused channel already closed");
            return;
        };
        warn!(channel=%channel_id, "Closing the channel: its input was refused");
        // As for a close: nothing held for the channel goes to the target, and
        // no recording is started for it.
        if let TargetSessionState::Awaiting { recordings, .. } = &mut self.target_session {
            recordings.retain(|(parked, _)| *parked != channel_id);
        }
        if let Some(channel) = self.channels.get_mut(&channel_id) {
            channel.audit.drop_held_input();
        }
        let _ = self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Abort));
    }

    fn _channel_eof(&mut self, server_channel_id: ServerChannelId) -> Result<()> {
        if self.rc_state == RCState::Disconnected || self.session_handle.is_none() {
            debug!(channel=%server_channel_id.0, "Ignoring eof after backend shutdown");
            return Ok(());
        }

        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, "EOF");
        // Behind the input it ends, which is still held for its recording.
        if let Some(channel_state) = self.channels.get_mut(&channel_id)
            && channel_state.audit.holds_input()
        {
            channel_state.audit.hold_input(HeldInput::Eof);
            return Ok(());
        }
        let _ = self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Eof));
        Ok(())
    }

    pub fn _channel_signal(&self, server_channel_id: ServerChannelId, signal: Sig) -> Result<()> {
        if self.rc_state == RCState::Disconnected || self.session_handle.is_none() {
            debug!(channel=%server_channel_id.0, ?signal, "Ignoring signal after backend shutdown");
            return Ok(());
        }

        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, ?signal, "Signal");
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::Signal(signal),
        ))?;
        Ok(())
    }

    fn send_command(&self, command: RCCommand) -> Result<(), SshClientError> {
        self.rc_tx
            .send((command, None))
            .map_err(|_| SshClientError::MpscError)
    }

    /// Send a command and pass its result to `on_reply` in a separate task.
    /// The reply can take a round trip to the target, and the event loop
    /// must not wait for it: the client and the target's other channels
    /// would stall.
    ///
    /// The wait is bounded ([`reply_limit`]): a target connection that has
    /// stopped sending (russh#789) never answers a channel open, and without
    /// a bound the client's open would hang silently for the life of the
    /// session. Past the bound `on_reply` gets [`SshClientError::NoReply`].
    fn send_command_with_reply<F>(
        &self,
        command: RCCommand,
        on_reply: impl FnOnce(Result<(), SshClientError>) -> F + Send + 'static,
    ) where
        F: Future<Output = ()> + Send,
    {
        let kind = command_kind(&command);
        let limit = reply_limit(&command);
        let opening = opening_channel(&command);
        let rc_tx = self.rc_tx.clone();
        let (tx, rx) = oneshot::channel();
        // A failed send drops `tx`, so `on_reply` gets an error
        let _ = self.rc_tx.send((command, Some(tx)));
        tokio::spawn(
            async move {
                let result = wait_for_reply(rx, limit).await;
                if let Err(SshClientError::NoReply(_)) = result {
                    warn!(
                        command = kind,
                        channel = ?opening,
                        ?limit,
                        "No reply from the target connection; failing the request"
                    );
                    // Should the open still complete later, close the
                    // target-side channel it would leave behind.
                    if let Some(id) = opening {
                        let _ = rc_tx.send((RCCommand::Channel(id, ChannelOperation::Close), None));
                    }
                }
                on_reply(result).await;
            }
            .in_current_span(),
        );
    }

    pub fn _disconnect(&self) {
        debug!("Client disconnect requested");
        self.request_disconnect();
    }

    fn request_disconnect(&self) {
        debug!("Disconnecting");
        let _ = self.rc_abort_tx.send(());
        if self.rc_state != RCState::NotInitialized && self.rc_state != RCState::Disconnected {
            let _ = self.send_command(RCCommand::Disconnect);
        }
    }

    /// Tells the client that its connection is one too many, and closes it. It
    /// has no channel yet, so there is nothing to wait for first, and a client
    /// that does not read is cut off soon.
    fn close_for_no_room(&mut self, handle: russh::server::Handle) {
        let Some(protocol_task) = self.protocol_task.take() else {
            return;
        };
        tokio::spawn(tokio::time::timeout(DISCONNECT_NOTICE_GAP, async move {
            let _ = handle
                .disconnect(
                    russh::Disconnect::TooManyConnections,
                    "too many connections".into(),
                    String::new(),
                )
                .await;
            // Dropped, and so ended, if it takes longer.
            let _ = protocol_task.await;
        }));
    }

    async fn disconnect_server(&mut self) {
        // Entries stay in place: several callers return into the running event
        // loop, which still needs the channels to record trailing output and to
        // map target events back to the client. Closing twice is harmless —
        // `session_handle` is cleared below, so the second pass sends nothing.
        let channels = self
            .channels
            .values()
            .filter(|channel| channel.is_open())
            .filter_map(Channel::server_id)
            .collect::<Vec<_>>();

        if let Some(handle) = self.session_handle.clone() {
            for ch in channels {
                let _ = self.channel_writer.close(handle.clone(), ch.0, None);
            }
        }

        // Bounded: a client whose window is full never lets the queue
        // drain, and this runs on the event loop.
        let flushed = tokio::time::timeout(DISCONNECT_FLUSH_TIMEOUT, self.channel_writer.flush())
            .await
            .is_ok();

        if let Some(mut protocol_task) = self.protocol_task.take() {
            // A flush only proves the messages reached russh's queue, so a
            // client that is reading gets a moment to receive them; one that
            // is not gets nothing more and is cut immediately. Spawned rather
            // than awaited: this can run inside a russh callback, and russh
            // cannot write anything until that callback returns.
            let delay = if !flushed {
                warn!("Client is not reading; closing its connection");
                Duration::ZERO
            } else if self.rc_state == RCState::Disconnected {
                // The target ended the session. Its last output may still be on
                // a slow network: the client closes once it has all of it.
                OUTPUT_STALL_LIMIT
            } else {
                DISCONNECT_FLUSH_TIMEOUT
            };
            // A channel close says nothing about the connection, so a dead
            // target never gives the client a reason to let go of the socket
            // (#2520). It goes only to a client that is still reading, and
            // only after `DISCONNECT_NOTICE_GAP`.
            let handle = flushed.then(|| self.session_handle.clone()).flatten();
            let description = self.disconnect_description.clone();
            tokio::spawn(async move {
                if let Some(handle) = handle {
                    tokio::time::sleep(DISCONNECT_NOTICE_GAP).await;
                    let _ = tokio::time::timeout(
                        DISCONNECT_FLUSH_TIMEOUT,
                        handle.disconnect(
                            russh::Disconnect::ByApplication,
                            description,
                            String::new(),
                        ),
                    )
                    .await;
                }
                let _ = tokio::time::timeout(
                    delay.saturating_sub(DISCONNECT_NOTICE_GAP),
                    &mut protocol_task,
                )
                .await;
                drop(protocol_task);
            });
        }

        self.session_handle = None;
    }
}

impl Drop for ServerSession {
    fn drop(&mut self) {
        let _ = self.rc_abort_tx.send(());
        // A session that only probed counts as one failed login. Recorded
        // here because the listener ends an unauthenticated session by
        // dropping it. Not when it was evicted: a flood from other sources
        // would charge the victim's address and username
        if let Some((username, method)) = self.take_failed_probe() {
            let login_protection = self.services.login_protection.clone();
            let remote_ip = self.remote_address.ip();
            tokio::spawn(async move {
                login_protection
                    .note_failed_login(remote_ip, &username, crate::PROTOCOL_NAME, method)
                    .await;
            });
        }
        info!("Closed session");
        debug!("Dropped");
    }
}

/// How long [`ServerSession::send_command_with_reply`] waits for the target
/// connection to answer a command. A target answers a session channel open
/// or a request within milliseconds; no reply after this long means the
/// target connection has stopped sending.
const TARGET_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// A `direct-tcpip` or `direct-streamlocal` open is only answered once the
/// target has connected onwards, which may take until its own TCP connect
/// times out (about two minutes on Linux), so it gets longer.
const TARGET_FORWARD_OPEN_TIMEOUT: Duration = Duration::from_secs(150);

const fn reply_limit(command: &RCCommand) -> Duration {
    match command {
        RCCommand::Channel(
            _,
            ChannelOperation::OpenDirectTCPIP(_) | ChannelOperation::OpenDirectStreamlocal(_),
        ) => TARGET_FORWARD_OPEN_TIMEOUT,
        _ => TARGET_REPLY_TIMEOUT,
    }
}

/// The channel a command opens, if it is a channel open.
const fn opening_channel(command: &RCCommand) -> Option<Uuid> {
    match command {
        RCCommand::Channel(
            id,
            ChannelOperation::OpenShell
            | ChannelOperation::OpenDirectTCPIP(_)
            | ChannelOperation::OpenDirectStreamlocal(_),
        ) => Some(*id),
        _ => None,
    }
}

/// What a command is, for logs: never its arguments (commands, environment
/// values and paths stay out of the log).
const fn command_kind(command: &RCCommand) -> &'static str {
    match command {
        RCCommand::Connect(_) => "connect",
        RCCommand::CheckHostKey { .. } => "check host key",
        RCCommand::Channel(_, operation) => match operation {
            ChannelOperation::OpenShell => "open session channel",
            ChannelOperation::OpenDirectTCPIP(_) => "open direct-tcpip channel",
            ChannelOperation::OpenDirectStreamlocal(_) => "open direct-streamlocal channel",
            ChannelOperation::OpenX11(..) => "open x11 channel",
            ChannelOperation::RequestPty(_) => "pty request",
            ChannelOperation::ResizePty(_) => "window change",
            ChannelOperation::RequestShell => "shell request",
            ChannelOperation::RequestEnv(..) => "env request",
            ChannelOperation::RequestExec(_) => "exec request",
            ChannelOperation::RequestX11(_) => "x11 request",
            ChannelOperation::AgentForward => "agent forwarding request",
            ChannelOperation::RequestSubsystem(_) => "subsystem request",
            ChannelOperation::Data(_) | ChannelOperation::ExtendedData { .. } => "data",
            ChannelOperation::Close => "close",
            ChannelOperation::Abort => "abort",
            ChannelOperation::Eof => "eof",
            ChannelOperation::Signal(_) => "signal",
            ChannelOperation::RequestCharge(_) => "request charge",
        },
        RCCommand::ForwardTCPIP(..) => "tcpip-forward",
        RCCommand::CancelTCPIPForward(..) => "cancel-tcpip-forward",
        RCCommand::StreamlocalForward(_) => "streamlocal-forward",
        RCCommand::CancelStreamlocalForward(_) => "cancel-streamlocal-forward",
        RCCommand::Disconnect => "disconnect",
    }
}

/// Wait up to `limit` for the target connection's answer to a command. A
/// dropped sender (the client task is gone) is an error, not a hang.
async fn wait_for_reply(
    reply: oneshot::Receiver<Result<(), SshClientError>>,
    limit: Duration,
) -> Result<(), SshClientError> {
    match tokio::time::timeout(limit, reply).await {
        Ok(result) => result.unwrap_or(Err(SshClientError::MpscError)),
        Err(_) => Err(SshClientError::NoReply(limit)),
    }
}

#[cfg(test)]
mod recording_tests;

#[cfg(test)]
mod user_limit_tests;

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    use time::OffsetDateTime;
    use tokio::sync::{broadcast, oneshot};
    use uuid::Uuid;
    use warpgate_common::auth::{AuthResult, AuthStateUserInfo, CredentialKind};

    use super::{
        ChannelOperation, MAX_WEB_AUTH_WAITS, PendingKeyboardInteractiveAuth, RCCommand,
        SshClientError, TARGET_FORWARD_OPEN_TIMEOUT, TARGET_REPLY_TIMEOUT, WebApprovalWait,
        WebAuthStep, bump_waits, carry_forward, is_reserved_env_name, next_web_auth_step,
        reply_limit, round_creates_wait, wait_for_reply, wait_for_state,
    };

    const INTERVAL: Duration = Duration::from_secs(3600);

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(secs).unwrap()
    }

    /// A client cannot set the variables Warpgate injects about the user;
    /// everything else a client sends still passes.
    #[test]
    fn client_env_requests_in_the_warpgate_namespace_are_refused() {
        for name in [
            "WARPGATE_USERNAME",
            "WARPGATE_AUTHENTICATION_TYPE",
            "WARPGATE_ANYTHING_ELSE",
        ] {
            assert!(is_reserved_env_name(name), "{name} must be dropped");
        }
        for name in ["LANG", "TERM", "LC_ALL", "MY_WARPGATE_USERNAME", "WARPGATE"] {
            assert!(!is_reserved_env_name(name), "{name} must pass through");
        }
    }

    /// The step-up gate and the `last_sso_at` stamp must both refuse an
    /// approval that the grace-period bypass injected. Otherwise a user whose
    /// credential policy lists `WebUserApproval` re-stamps `last_sso_at` on
    /// every reconnect inside `web_approval_grace_period_seconds`, and the
    /// step-up interval never fires again.
    #[test]
    fn a_bypassed_web_approval_neither_satisfies_step_up_nor_stamps_last_sso_at() {
        let now = at(1_700_000_000);
        let fresh = Some(now - time::Duration::seconds(60));

        // A real approval from a fresh session: gate satisfied, stamp offered.
        assert!(super::web_approval_step_up_stamp(true, false, fresh, INTERVAL, now).is_some());

        // The same credential, injected by the grace-period bypass: neither.
        assert_eq!(
            super::web_approval_step_up_stamp(true, true, fresh, INTERVAL, now),
            None,
            "a grace-period bypass must not count as a step-up handshake, or \
             last_sso_at is re-stamped on every reconnect inside the window"
        );

        // No approval at all: the gate falls through to the freshness read.
        assert_eq!(
            super::web_approval_step_up_stamp(false, false, fresh, INTERVAL, now),
            None
        );
        assert_eq!(
            super::web_approval_step_up_stamp(false, true, fresh, INTERVAL, now),
            None
        );
    }

    /// A week-old web session may approve a login, but the approval neither
    /// satisfies the step-up nor stamps the key.
    #[test]
    fn an_approval_from_a_stale_web_session_does_not_satisfy_step_up_or_stamp() {
        let now = at(1_700_000_000);
        let week_old = Some(now - time::Duration::days(7));
        assert_eq!(
            super::web_approval_step_up_stamp(true, false, week_old, INTERVAL, now),
            None
        );
        // Just past the interval is stale; exactly at it is still fresh.
        let past = Some(now - time::Duration::seconds(3601));
        assert_eq!(
            super::web_approval_step_up_stamp(true, false, past, INTERVAL, now),
            None
        );
        let edge = Some(now - time::Duration::seconds(3600));
        assert_eq!(
            super::web_approval_step_up_stamp(true, false, edge, INTERVAL, now),
            edge
        );
    }

    /// A session with no SSO stamp (password-only, or another user's whose
    /// stamp the decision did not carry) proves nothing, however recent.
    #[test]
    fn an_approval_from_a_session_without_a_stamp_proves_nothing() {
        let now = at(1_700_000_000);
        assert_eq!(
            super::web_approval_step_up_stamp(true, false, None, INTERVAL, now),
            None
        );
    }

    /// A fresh session satisfies the step-up, and the key is stamped with the
    /// session's own time, never with the moment of the approval.
    #[test]
    fn a_fresh_web_session_stamps_the_key_with_its_own_time_not_now() {
        let now = at(1_700_000_000);
        let session_stamp = now - time::Duration::seconds(1800);
        let stamp =
            super::web_approval_step_up_stamp(true, false, Some(session_stamp), INTERVAL, now);
        assert_eq!(stamp, Some(session_stamp));
        assert_ne!(stamp, Some(now));
    }

    #[test]
    fn rejected_public_key_auth_advertises_only_configured_methods() {
        use russh::{MethodKind, MethodSet};

        let configured_methods = MethodSet::from(&[MethodKind::PublicKey][..]);
        let auth = super::reject_with_allowed_auth_methods(configured_methods.clone());

        let russh::server::Auth::Reject {
            proceed_with_methods: Some(advertised_methods),
            ..
        } = auth
        else {
            panic!("expected an authentication rejection with advertised methods");
        };

        assert_eq!(advertised_methods, configured_methods);
        assert!(!advertised_methods.contains(&MethodKind::Password));
        assert!(!advertised_methods.contains(&MethodKind::KeyboardInteractive));
    }

    fn accepted() -> AuthResult {
        AuthResult::Accepted {
            user_info: AuthStateUserInfo {
                id: warpgate_common::UserId(Uuid::nil()),
                username: "someone".to_owned(),
            },
        }
    }

    fn need_web_approval() -> AuthResult {
        AuthResult::Need(
            [CredentialKind::WebUserApproval]
                .into_iter()
                .collect::<HashSet<_>>(),
        )
    }

    fn wait_bound_to(
        identification_string: &str,
        sender: &broadcast::Sender<AuthResult>,
    ) -> WebApprovalWait {
        WebApprovalWait {
            receiver: Some(sender.subscribe()),
            identification_string: identification_string.to_owned(),
            deadline: None,
            round: 7,
            url_shown: true,
            farewell: false,
        }
    }

    /// I3: a wait is bound to one principal. `get_auth_state` mints a new
    /// `AuthState` when the username changes, while a carried receiver still
    /// points at the previous state's channel — so a mismatching state key must
    /// discard the wait rather than let one principal's approval wake another's
    /// session.
    #[test]
    fn unit_web_auth_state_id_mismatch_discards_the_wait() {
        let (sender, _) = broadcast::channel::<AuthResult>(1);
        let mine = "1A2B";
        let theirs = "9F0E";

        let kept = wait_for_state(Some(wait_bound_to(mine, &sender)), mine)
            .expect("a wait bound to the current state must survive");
        assert_eq!(kept.round, 7);
        assert!(kept.receiver.is_some());

        assert!(
            wait_for_state(Some(kept), theirs).is_none(),
            "a wait bound to a different auth state must be discarded"
        );
    }

    /// I6: the wait counter lives on the connection, not on the wait, so the I3
    /// discard path inherits it. If a mid-connection username switch reset the
    /// budget, a client could alternate usernames to sustain waits — and each
    /// restart allocates an `AuthState` the store retains for ten minutes.
    #[test]
    fn unit_web_auth_discard_path_inherits_the_wait_counter() {
        let (sender, _) = broadcast::channel::<AuthResult>(1);

        // Three waits already spent on this connection.
        let mut used = 0u8;
        for _ in 0..MAX_WEB_AUTH_WAITS {
            let (next, capped) = bump_waits(used);
            used = next;
            assert!(!capped);
        }

        // A username switch discards the carried wait entirely...
        assert!(wait_for_state(Some(wait_bound_to("1A2B", &sender)), "9F0E").is_none());

        // ...and the wait it forces is charged against the inherited count.
        let (used, capped) = bump_waits(used);
        assert_eq!(used, MAX_WEB_AUTH_WAITS + 1);
        assert!(capped, "a discard must not restart the wait budget");
    }

    /// One entry into `web_approval_round_auto`, charging the per-connection
    /// budget exactly where the real round does.
    fn round(
        used: u8,
        pending: Option<&WebApprovalWait>,
        identification_string: &str,
        totp_outstanding: bool,
    ) -> (u8, bool) {
        if round_creates_wait(pending, identification_string, totp_outstanding) {
            bump_waits(used)
        } else {
            (used, false)
        }
    }

    /// I6: the cap counts waits regardless of which block created them. The
    /// TOTP-outstanding block creates a wait too — it subscribes and stores one —
    /// so it must charge the budget. Without this a TOTP+web user gets an
    /// uncharged wait, and repeated TOTP-outstanding rounds re-subscribe for
    /// free.
    #[test]
    fn unit_web_auth_totp_outstanding_round_charges_the_budget() {
        let (sender, _) = broadcast::channel::<AuthResult>(1);
        let state = "1A2B";

        // Each TOTP-outstanding round carries the previous round's wait, so the
        // state key matches — the charge must not be skipped on that account.
        let carried = wait_bound_to(state, &sender);

        let mut used = 0u8;
        for _ in 0..MAX_WEB_AUTH_WAITS {
            let (next, capped) = round(used, Some(&carried), state, true);
            assert!(
                next > used,
                "a TOTP-outstanding round must consume one from the budget"
            );
            used = next;
            assert!(!capped);
        }

        let (used, capped) = round(used, Some(&carried), state, true);
        assert_eq!(used, MAX_WEB_AUTH_WAITS + 1);
        assert!(
            capped,
            "a TOTP-outstanding round past the cap must reject, not create a fourth wait"
        );
    }

    /// A farewell round rejects without creating anything, so it must not charge
    /// the budget.
    #[test]
    fn unit_web_auth_farewell_round_does_not_charge_the_budget() {
        let (sender, _) = broadcast::channel::<AuthResult>(1);
        let state = "1A2B";
        let mut farewell = wait_bound_to(state, &sender);
        farewell.farewell = true;

        assert!(!round_creates_wait(Some(&farewell), state, false));
        // Even with TOTP still outstanding, the farewell reject comes first.
        assert!(!round_creates_wait(Some(&farewell), state, true));
        assert_eq!(
            round(MAX_WEB_AUTH_WAITS, Some(&farewell), state, true),
            (MAX_WEB_AUTH_WAITS, false)
        );
    }

    /// Rounds 2..N reuse the carried wait, so they charge nothing — the budget
    /// bounds waits, not rounds.
    #[test]
    fn unit_web_auth_poll_round_does_not_charge_the_budget() {
        let (sender, _) = broadcast::channel::<AuthResult>(1);
        let state = "1A2B";
        let carried = wait_bound_to(state, &sender);

        assert!(!round_creates_wait(Some(&carried), state, false));
        assert_eq!(round(1, Some(&carried), state, false), (1, false));

        // A wait bound to another principal is discarded, which does create one.
        assert!(round_creates_wait(Some(&carried), "9F0E", false));
        // As does having no wait at all.
        assert!(round_creates_wait(None, state, false));
    }

    /// I6: the cap counts **waits**, not rounds — three waits pass and the
    /// fourth rejects. A per-round increment would reject real users at roughly
    /// 30 s at the 10 s cadence, making the 2 m budget unreachable and the
    /// farewell path dead code.
    #[test]
    fn unit_web_auth_wait_cap_permits_exactly_three_waits() {
        assert_eq!(MAX_WEB_AUTH_WAITS, 3);
        assert_eq!(bump_waits(0), (1, false));
        assert_eq!(bump_waits(1), (2, false));
        assert_eq!(bump_waits(2), (3, false));
        assert_eq!(bump_waits(3), (4, true));
    }

    /// I6: the counter saturates rather than wrapping. Post-cap, every further
    /// attempt still increments before rejecting, so a wrapping `u8` would hand
    /// the client a fresh three-wait budget every ~256 attempts — silently,
    /// since the release profile sets no `overflow-checks`.
    #[test]
    fn unit_web_auth_wait_cap_saturates_instead_of_wrapping() {
        assert_eq!(bump_waits(u8::MAX), (u8::MAX, true));
        assert_ne!(bump_waits(u8::MAX).0, 0);
    }

    /// I4: the wait — and therefore its live broadcast receiver — has to survive
    /// being carried from one keyboard-interactive round to the next. The naive
    /// implementation drops the receiver every round, so there are zero
    /// subscribers at the moment `complete()` sends, `send()` returns `Err`,
    /// warpgate discards it, and approval is only noticed at the next tick.
    #[tokio::test]
    async fn unit_web_auth_wait_receiver_survives_a_round() {
        let (sender, _) = broadcast::channel::<AuthResult>(1);
        let previous = PendingKeyboardInteractiveAuth {
            otp_prompt_sent: true,
            web_approval_wait: Some(WebApprovalWait {
                receiver: Some(sender.subscribe()),
                identification_string: "AAAA".to_owned(),
                deadline: None,
                round: 1,
                url_shown: true,
                farewell: false,
            }),
        };

        let next = carry_forward(previous);

        let carried = next
            .web_approval_wait
            .expect("the wait must be carried into the next round");
        let mut receiver = carried
            .receiver
            .expect("the carried wait must still hold its receiver");

        sender
            .send(accepted())
            .expect("the carried receiver must still be subscribed");
        assert!(matches!(
            receiver.recv().await,
            Ok(AuthResult::Accepted { .. })
        ));
    }

    /// I2: an `Accepted` verdict is the only thing that accepts, and it does so
    /// unconditionally.
    #[test]
    fn unit_web_auth_accepted_verdict_accepts() {
        let now = Instant::now();
        assert_eq!(
            next_web_auth_step(now, Some(now + Duration::from_secs(60)), true, &accepted()),
            WebAuthStep::Accept
        );
    }

    /// Accept wins over an expired budget: by the time a verdict of `Accepted`
    /// exists, `_auth_accept`, `complete()` and the `last_sso_at` stamp have
    /// already run, so rejecting on a stale deadline would discard a completed
    /// authentication.
    #[test]
    fn unit_web_auth_accepted_beats_expired_deadline() {
        let now = Instant::now();
        assert_eq!(
            next_web_auth_step(now, Some(now - Duration::from_secs(1)), true, &accepted()),
            WebAuthStep::Accept
        );
    }

    /// I2: the browser-reject sequence — `api_reject_auth` fires the same wake
    /// signal as an approval, so a `Rejected` verdict must reject at once
    /// rather than waiting out the budget.
    #[test]
    fn unit_web_auth_rejected_verdict_rejects_immediately() {
        let now = Instant::now();
        assert_eq!(
            next_web_auth_step(
                now,
                Some(now + Duration::from_secs(60)),
                true,
                &AuthResult::Rejected
            ),
            WebAuthStep::Reject { message: None }
        );
    }

    /// First zero-prompt round with budget left: poll again, carrying the URL.
    #[test]
    fn unit_web_auth_need_first_round_includes_url() {
        let now = Instant::now();
        assert_eq!(
            next_web_auth_step(
                now,
                Some(now + Duration::from_secs(60)),
                false,
                &need_web_approval()
            ),
            WebAuthStep::PollAgain { include_url: true }
        );
    }

    /// I5 / SC2: once the URL has been shown, later rounds must suppress it —
    /// PuTTY and Paramiko print the instruction field on every round.
    #[test]
    fn unit_web_auth_need_later_round_suppresses_url() {
        let now = Instant::now();
        assert_eq!(
            next_web_auth_step(
                now,
                Some(now + Duration::from_secs(60)),
                true,
                &need_web_approval()
            ),
            WebAuthStep::PollAgain { include_url: false }
        );
    }

    /// A deadline that has not been set yet (the first zero-prompt round has
    /// not happened) can never expire.
    #[test]
    fn unit_web_auth_need_without_deadline_polls_again() {
        let now = Instant::now();
        assert_eq!(
            next_web_auth_step(now, None, false, &need_web_approval()),
            WebAuthStep::PollAgain { include_url: true }
        );
    }

    /// SC3: budget expiry rejects, and carries the not-confirmed text so it can
    /// be delivered in a farewell round (`Auth::Reject` has no message field).
    #[test]
    fn unit_web_auth_need_expired_deadline_rejects_with_message() {
        let now = Instant::now();
        let step = next_web_auth_step(
            now,
            Some(now - Duration::from_secs(1)),
            true,
            &need_web_approval(),
        );
        let WebAuthStep::Reject {
            message: Some(message),
        } = step
        else {
            panic!("expected a Reject carrying a message, got {step:?}");
        };
        assert!(
            message.contains("not confirmed"),
            "farewell message should carry the not-confirmed text, got {message:?}"
        );
    }

    /// Exact boundary: `now == deadline` is expired, matching the `now >= deadline`
    /// test in the spec algorithm.
    #[test]
    fn unit_web_auth_need_exact_boundary_deadline_rejects() {
        let now = Instant::now();
        assert!(matches!(
            next_web_auth_step(now, Some(now), true, &need_web_approval()),
            WebAuthStep::Reject { message: Some(_) }
        ));
    }

    /// A target connection that never answers (russh#789) fails the command
    /// once the bound has passed instead of holding the open for good.
    #[tokio::test]
    async fn unit_command_reply_wait_ends_at_the_limit() {
        let (_reply_tx, reply_rx) = oneshot::channel();
        let limit = Duration::from_millis(50);

        let result = tokio::time::timeout(Duration::from_secs(5), wait_for_reply(reply_rx, limit))
            .await
            .expect("the wait must end at its limit");

        assert!(matches!(result, Err(SshClientError::NoReply(l)) if l == limit));
    }

    #[tokio::test]
    async fn unit_command_reply_wait_returns_the_reply() {
        let (reply_tx, reply_rx) = oneshot::channel();
        reply_tx.send(Ok(())).unwrap();

        let result = wait_for_reply(reply_rx, Duration::from_secs(30)).await;

        assert!(result.is_ok());
    }

    #[test]
    fn unit_command_reply_limit_is_longer_only_for_forwarded_opens() {
        let id = Uuid::nil();
        assert_eq!(
            reply_limit(&RCCommand::Channel(id, ChannelOperation::OpenShell)),
            TARGET_REPLY_TIMEOUT
        );
        assert_eq!(
            reply_limit(&RCCommand::ForwardTCPIP("localhost".into(), 1)),
            TARGET_REPLY_TIMEOUT
        );
        assert_eq!(
            reply_limit(&RCCommand::Channel(
                id,
                ChannelOperation::OpenDirectStreamlocal("/tmp/socket".into())
            )),
            TARGET_FORWARD_OPEN_TIMEOUT
        );
    }

    #[test]
    fn host_key_prompt_trusts_only_an_exact_y() {
        assert_eq!(super::host_key_prompt_answer(b"y"), Some(true));
        assert_eq!(super::host_key_prompt_answer(b"n"), Some(false));
        for other in [&b""[..], b"Y", b"yes", b"y\n", b"yy", b"ls\n", b"\x03"] {
            assert_eq!(
                super::host_key_prompt_answer(other),
                None,
                "{other:?} must not answer the host-key prompt"
            );
        }
    }

    #[test]
    fn host_key_prompt_keeps_pty_input_from_the_target() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let active = AtomicBool::new(true);
        assert!(super::host_key_prompt_consumes_input(true, &active));
        // Forwarded input without a PTY (exec/scp payloads) is never held.
        assert!(!super::host_key_prompt_consumes_input(false, &active));
        active.store(false, Ordering::SeqCst);
        assert!(!super::host_key_prompt_consumes_input(true, &active));
    }
}
