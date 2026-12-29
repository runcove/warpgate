//! The one-time handoff that gives a browser a session on a host bound to an
//! HTTP target (a "bound host").
//!
//! Sign-in happens on the control-plane host only, and its session cookie is
//! host-only, so a bound host never receives it. A browser without a session
//! on a bound host gets one this way:
//!
//! 1. The bound host ([`open`]) records the target, its binding, the page to
//!    return to and the hash of a fresh nonce, gives the browser the nonce in
//!    the HttpOnly [`crate::common::HANDOFF_COOKIE_NAME`] cookie, and sends it to the
//!    control plane's [`START_PATH`] with the challenge.
//! 2. The control plane, once the browser is signed in there and the user may
//!    use the target, mints a token for the challenge ([`mint`]) and sends the
//!    browser back to the bound host's [`REDEEM_PATH`] with it. Where the two
//!    hosts share a domain, the address holds only half of the token; the
//!    other half, the key, is in a short-lived HttpOnly cookie for that domain
//!    ([`split_token`]). A challenge the server did not issue, or one already
//!    used, mints nothing.
//! 3. The bound host deletes the handoff by the token's hash before checking
//!    anything ([`redeem`]), then requires the same binding and the nonce
//!    cookie the challenge was issued with. Only then does it give the
//!    browser a session that counts on that host only.
//!
//! The nonce ties the token to the browser that started the handoff: a link
//! carrying someone else's challenge or token completes nothing in a victim's
//! browser, which holds no matching nonce.
//!
//! The key ties the token to the browser it was minted for. The bound host's
//! pages belong to the app, which can read any address on that host (a popup
//! or frame it opened, a service worker that sees every navigation) and can
//! open a handoff of its own, whose nonce it then knows. It can read neither
//! the key's cookie nor a `Cookie` header, so the address alone redeems
//! nothing. Where the hosts share no domain (an IP address, or names under
//! different domains) no cookie reaches both, and the whole token is in the
//! address. There, and everywhere else too, no page is shown at an address
//! whose token still counts: the redeem spends it before it answers.
//!
//! Challenge and token travel in a URL's query: both are single-use and
//! short-lived, the redirects that carry them say `Referrer-Policy:
//! no-referrer`. Log lines hold no query value
//! (`warpgate_common_http::logging::redacted_uri`), so neither appears in
//! the request log, and the proxy strips [`HANDOFF_TOKEN_PARAM`] as it
//! strips the ticket parameter, so the target never sees the token.

use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use governor::{DefaultKeyedRateLimiter, Quota};
use http::StatusCode;
use poem::error::NotFoundError;
use poem::session::Session;
use poem::web::Data;
use poem::web::cookie::CookieJar;
use poem::{FromRequest, Request, Response};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, TransactionTrait};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::helpers::hash::{generate_ticket_secret, hash_secret};
use warpgate_common::{TargetId, UserId, UserSessionId, WarpgateError, same_binding_hostname};
use warpgate_common_http::PlainHttpListener;
use warpgate_common_http::auth::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
    UnauthenticatedRequestContext,
};
use warpgate_common_http::ext::is_navigation_request;
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_common_http::ticket_query::without_ticket_query_param;
use warpgate_core::ConfigProvider;
use warpgate_core::live_streams::host_binding;
use warpgate_core::target_refusals::RequestOrigin;
use warpgate_db_entities::HttpHandoff;

use crate::access_page::cannot_open_page;
use crate::api::sso_provider_list::is_safe_redirect_target;
use crate::app_names::{count_opening, request_app_name};
use crate::catchall::{bound_to_host, get_target_by_request_host};
use crate::common::{
    BoundSessionAuthorization, GatewayPages, HANDOFF_COOKIE_NAME, SessionExt, SessionRotation,
    bound_host_return_url, decoded_cookie_name, force_step_up, gateway_pages_for,
    gateway_redirect_with, http_step_up_interval, is_https_navigation, open_handoff,
};
use crate::middleware::target_bound_to_request_host;
use crate::session::{SESSION_ID_SESSION_KEY, SessionStore};
use crate::step_up::{StepUpSessionExt, is_session_step_up_stale};

/// The bound host's begin route, under `/@warpgate`: starts a handoff for
/// a page on that host named in [`BEGIN_NEXT_PARAM`] ([`begin_endpoint`]).
pub const BEGIN_PATH: &str = "/handoff/begin";
/// The query parameter naming the page on the bound host to return to after
/// [`BEGIN_PATH`]'s handoff.
pub const BEGIN_NEXT_PARAM: &str = "next";
/// The optional query parameter of [`BEGIN_PATH`] (and, carried on, of
/// [`START_PATH`]) that asks for the gateway login page's password form
/// instead of single-provider auto-SSO, when its one value is
/// [`LOGIN_PASSWORD_VALUE`].
pub const LOGIN_PARAM: &str = "login";
/// The one value of [`LOGIN_PARAM`] that counts, compared exactly.
pub const LOGIN_PASSWORD_VALUE: &str = "password";
/// The control plane's mint route, under `/@warpgate`.
pub const START_PATH: &str = "/handoff/start";
/// The bound host's redeem route, under `/@warpgate`.
pub const REDEEM_PATH: &str = "/handoff";
/// The query parameter carrying the challenge to [`START_PATH`]. Log lines
/// never hold its value, as they hold no query value
/// (`warpgate_common_http::logging::redacted_uri`).
pub const HANDOFF_CHALLENGE_PARAM: &str =
    warpgate_common_http::ticket_query::HANDOFF_CHALLENGE_QUERY_PARAM;
/// The query parameter carrying the token to [`REDEEM_PATH`].
pub const HANDOFF_TOKEN_PARAM: &str = warpgate_common_http::ticket_query::HANDOFF_QUERY_PARAM;
/// The query parameter a refused handoff adds to the page it sends the
/// browser back to, so the handoff that page opens is known to be a retry.
/// A retry that is refused too ends on a 403 instead of another retry: a
/// browser that blocks this host's cookies never holds the nonce. Removed
/// again from the page a handoff completes on.
pub const HANDOFF_RETRY_PARAM: &str = "warpgate-handoff-retry";

/// The start of the name of the cookie holding a token's key ([`split_token`]);
/// the hash of the token's half in the address follows, so that handoffs side
/// by side each keep their own. Not one of
/// [`crate::common::WARPGATE_COOKIE_NAMES`]: its path is [`REDEEM_PATH`], where
/// Warpgate answers everything itself, and the proxy takes it out of any other
/// request ([`is_key_cookie_name`]).
const KEY_COOKIE_PREFIX: &str = "__Secure-warpgate-handoff-key-";
/// The length of each half of a token that is split ([`split_token`]): 128
/// random bits, in hex.
const TOKEN_HALF: usize = 32;
/// The most cookies of one name tried as a token's key. A browser sends the
/// one Warpgate set; more are planted by another host of the shared domain.
const MAX_KEYS: usize = 4;

/// How long an opened handoff waits for the control plane. A sign-in there
/// that takes longer leaves the browser on a refusal saying so
/// ([`start_endpoint`]); opening the page again
/// starts a new handoff, which then completes without a second sign-in. The
/// nonce cookie lives as long.
pub const OPEN_LIFETIME: Duration = Duration::from_secs(120);
/// How long a minted token can be redeemed: one redirect.
pub const TOKEN_LIFETIME: Duration = Duration::from_secs(60);

/// The most handoffs for targets the store holds, expired ones not yet purged
/// included. At the ceiling [`open`] records none, for a target or an unknown
/// name, and the browser is refused ([`busy`]); stored handoffs for targets
/// are never evicted to make room, so a flood cannot push out the handoff of
/// a browser already on its way.
pub const MAX_STORED: u64 = 10_000;

/// The most handoffs the store holds for any one host, whether or not a
/// target is bound to it: a flood of handoffs opened on a single host is
/// refused there ([`busy`]) long before it fills the store for every other
/// host.
pub const MAX_STORED_PER_HOST: u64 = MAX_STORED / 10;

/// The most handoffs kept for unknown names ([`OpenedFor::UnknownName`]), in
/// a store of their own: made-up names never take the room of real ones. When
/// it is full the oldest is dropped and nobody is refused. It is larger than
/// [`MAX_STORED_PER_HOST`], or an unknown name could never reach that limit
/// and would show itself by it.
pub const MAX_STORED_UNKNOWN: u64 = 2 * MAX_STORED_PER_HOST;

/// What a handoff is opened for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenedFor {
    /// The target with this id, which the host is bound to.
    Target(TargetId),
    /// Nothing: no target is bound to the host, an app's name
    /// ([`crate::app_names`]). The visitor is not told so. Such a handoff
    /// takes every step up to the refusal after the sign-in, and never gets
    /// a token.
    UnknownName,
}

/// How many handoff steps of each kind one source address may take a minute
/// (opening on a bound host, starting on the control plane, redeeming), as
/// a burst that refills at the same rate. Each sign-in on a new host takes
/// one of each.
const PER_ADDRESS_PER_MINUTE: NonZeroU32 = NonZeroU32::MIN.saturating_add(59);

/// A rate-limited step of the handoff.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum Step {
    Open,
    Start,
    Redeem,
}

/// The per-source-address limit on each [`Step`], in memory on each node.
/// An IPv6 address counts by its /64 prefix, which one client typically holds
/// whole ([`rate_limit_address`]). A request whose address is unknown counts
/// against one shared bucket.
pub(crate) struct RateLimit(DefaultKeyedRateLimiter<(Step, Option<IpAddr>)>);

/// The address a request is rate-limited as: an IPv4 address (an IPv4-mapped
/// IPv6 one included) as it is, an IPv6 address as its /64 prefix.
fn rate_limit_address(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(std::net::Ipv6Addr::from_bits(
            v6.to_bits() & !u128::from(u64::MAX),
        )),
    }
}

impl RateLimit {
    pub(crate) fn per_minute(per_minute: NonZeroU32) -> Self {
        Self(DefaultKeyedRateLimiter::keyed(Quota::per_minute(
            per_minute,
        )))
    }

    /// Whether `ip` may take one more `step` now.
    pub(crate) fn allows(&self, step: Step, ip: Option<IpAddr>) -> bool {
        self.0
            .check_key(&(step, ip.map(rate_limit_address)))
            .is_ok()
    }
}

static RATE_LIMIT: LazyLock<RateLimit> =
    LazyLock::new(|| RateLimit::per_minute(PER_ADDRESS_PER_MINUTE));

/// Whether this request's source address may take one more `step`, from the
/// [`RateLimit`] in the request's data if there is one (tests), else the
/// node's own.
pub(crate) async fn within_rate_limit(
    req: &Request,
    services: &warpgate_core::Services,
    step: Step,
) -> bool {
    let ip = get_client_ip_addr(req, services).await;
    let limit = req
        .data::<Arc<RateLimit>>()
        .map_or(&*RATE_LIMIT, |limit| &**limit);
    let allowed = limit.allows(step, ip);
    if !allowed {
        tracing::info!(?step, client_ip = ?ip, "Refused a target-host handoff step: rate limited");
    }
    allowed
}

/// Forgets the addresses whose limit has refilled; run with the session
/// sweep.
pub fn vacuum_rate_limit() {
    RATE_LIMIT.0.retain_recent();
    RATE_LIMIT.0.shrink_to_fit();
}

/// The refusal of a handoff step past its rate limit.
pub(crate) fn rate_limited() -> Response {
    plain(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many sign-in attempts from this address. Wait a minute, then reload the page.\n",
    )
}

/// The refusal of a handoff when the store is at [`MAX_STORED`].
pub(crate) fn busy() -> Response {
    plain(
        StatusCode::SERVICE_UNAVAILABLE,
        "Signing in to this site is not possible right now. Try again in a few minutes.\n",
    )
}

fn plain(status: StatusCode, body: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(http::header::CACHE_CONTROL, "no-store")
        .content_type("text/plain; charset=utf-8")
        .body(body)
}

/// An opened handoff: the challenge goes to the control plane in the URL, the
/// nonce to the browser in the [`crate::common::HANDOFF_COOKIE_NAME`] cookie.
pub struct Opened {
    pub challenge: String,
    pub nonce: String,
}

/// Records a handoff on the host `binding`, returning to `next` (a path on
/// that host) once redeemed. `None`, recording nothing, when the store
/// already holds [`MAX_STORED`] handoffs, or [`MAX_STORED_PER_HOST`] for this
/// host. A handoff for an unknown name takes the same checks and writes, but
/// never leads back, so its `next` is not kept.
pub async fn open<C: ConnectionTrait>(
    db: &C,
    opened_for: OpenedFor,
    binding: &str,
    next: &str,
    now: OffsetDateTime,
) -> Result<Option<Opened>, WarpgateError> {
    let ceiling = Ceiling {
        stored: MAX_STORED,
        per_host: MAX_STORED_PER_HOST,
        unknown: MAX_STORED_UNKNOWN,
    };
    open_below(db, ceiling, opened_for, binding, next, now).await
}

/// The most handoffs [`open_below`] lets the store hold: for all targets, for
/// one host, and for all unknown names.
#[derive(Clone, Copy)]
struct Ceiling {
    stored: u64,
    per_host: u64,
    unknown: u64,
}

/// [`open`] below `ceiling`. Counted, then inserted: nodes opening handoffs
/// at the same moment can each pass the counts, so the store can go past
/// either ceiling by as many handoffs as are opened at once.
async fn open_below<C: ConnectionTrait>(
    db: &C,
    ceiling: Ceiling,
    opened_for: OpenedFor,
    binding: &str,
    next: &str,
    now: OffsetDateTime,
) -> Result<Option<Opened>, WarpgateError> {
    let stored = HttpHandoff::count_for_targets(db).await?;
    // A refusal on an unknown name is not logged: those come in floods, and are
    // counted instead (`count_opening`).
    let is_logged = opened_for != OpenedFor::UnknownName;
    if stored >= ceiling.stored {
        if is_logged {
            tracing::warn!(
                stored,
                max_stored = ceiling.stored,
                "Refused to open a target-host handoff: the handoff store is full"
            );
        }
        return Ok(None);
    }
    let for_host = HttpHandoff::count_for_host(db, binding).await?;
    if for_host >= ceiling.per_host {
        if is_logged {
            tracing::warn!(
                ?opened_for,
                stored = for_host,
                max_stored = ceiling.per_host,
                "Refused to open a target-host handoff: this host's share of the handoff store is full"
            );
        }
        return Ok(None);
    }
    // Done for a target's handoff too, so that both cost the same.
    HttpHandoff::trim_without_target(db, ceiling.unknown.saturating_sub(1)).await?;
    let (target_id, next) = match opened_for {
        OpenedFor::Target(target_id) => (target_id, next),
        OpenedFor::UnknownName => (HttpHandoff::NO_TARGET, "/"),
    };
    let challenge = generate_ticket_secret().expose_secret().clone();
    let nonce = generate_ticket_secret().expose_secret().clone();
    HttpHandoff::open(
        db,
        HttpHandoff::Opening {
            challenge_hash: hash_secret(&challenge),
            nonce_hash: hash_secret(&nonce),
            hostname: binding.to_owned(),
            target_id,
            next: next.to_owned(),
            expires: now + OPEN_LIFETIME,
        },
    )
    .await?;
    Ok(Some(Opened { challenge, nonce }))
}

/// The opened, unminted handoff this challenge names, for the control plane to
/// check the user's access to its target before [`mint`].
pub async fn opened<C: ConnectionTrait>(
    db: &C,
    challenge: &str,
    now: OffsetDateTime,
) -> Result<Option<HttpHandoff::Model>, WarpgateError> {
    HttpHandoff::opened(db, &hash_secret(challenge), now).await
}

/// Mints the token for this challenge, for the user signed in on the control
/// plane under `user_session_id`, whose browser session last did an SSO
/// handshake at `last_sso_at`. `None` when the challenge is unknown, expired
/// or already minted.
pub async fn mint<C: ConnectionTrait>(
    db: &C,
    challenge: &str,
    user_id: UserId,
    user_session_id: UserSessionId,
    last_sso_at: Option<OffsetDateTime>,
    signed_in_at: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Result<Option<String>, WarpgateError> {
    let token = generate_ticket_secret().expose_secret().clone();
    let minted = HttpHandoff::mint(
        db,
        &hash_secret(challenge),
        HttpHandoff::Minting {
            token_hash: hash_secret(&token),
            user_id,
            user_session_id,
            last_sso_at,
            signed_in_at,
            expires: now + TOKEN_LIFETIME,
        },
        now,
    )
    .await?;
    Ok(minted.then_some(token))
}

/// A minted handoff the bound host accepted ([`redeem`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redeemed {
    pub user_id: UserId,
    pub user_session_id: UserSessionId,
    /// The control-plane session's SSO stamp at mint, carried to the bound
    /// host's session so its step-up gate measures the same sign-in.
    pub last_sso_at: Option<OffsetDateTime>,
    /// When the control-plane session signed in, carried to the bound host's
    /// session so it ends at the same time.
    pub signed_in_at: Option<OffsetDateTime>,
    pub target_id: TargetId,
    pub hostname: String,
    pub next: String,
}

/// Why a bound host refused a handoff token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedeemRefusal {
    /// Unknown, expired or already used.
    UnknownToken,
    /// Minted for another host or target.
    WrongHost,
    /// The browser holds no nonce cookie, or not the one this handoff was
    /// opened with (another tab's handoff may have replaced it). `next` is
    /// the page on this host the handoff was opened for.
    WrongNonce { next: String },
}

impl RedeemRefusal {
    /// Whether the refused token was this host's to spend: a handoff row
    /// was found and deleted. A token that was never issued, or has already
    /// been spent, proves nothing about the browser holding it, so it
    /// changes nothing there.
    const fn spent_a_handoff(&self) -> bool {
        !matches!(self, Self::UnknownToken)
    }

    /// The refusal's name for the log, without the page it carries.
    const fn reason(&self) -> &'static str {
        match self {
            Self::UnknownToken => "UnknownToken",
            Self::WrongHost => "WrongHost",
            Self::WrongNonce { .. } => "WrongNonce",
        }
    }
}

/// Redeems `token` on the host bound to `target_id` at `hostname`, for a
/// browser holding `nonce` in its handoff cookie. The handoff is deleted
/// first, so a refused token cannot be tried again.
pub async fn redeem<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    token: &str,
    target_id: TargetId,
    hostname: &str,
    nonce: Option<&str>,
    now: OffsetDateTime,
) -> Result<Result<Redeemed, RedeemRefusal>, WarpgateError> {
    let Some(row) = HttpHandoff::take(db, &hash_secret(token), now).await? else {
        return Ok(Err(RedeemRefusal::UnknownToken));
    };
    if target_id == HttpHandoff::NO_TARGET
        || row.target_id != target_id
        || !same_binding_hostname(&row.hostname, hostname)
    {
        return Ok(Err(RedeemRefusal::WrongHost));
    }
    let nonce_matches = nonce.is_some_and(|nonce| {
        subtle::ConstantTimeEq::ct_eq(hash_secret(nonce).as_bytes(), row.nonce_hash.as_bytes())
            .into()
    });
    if !nonce_matches {
        return Ok(Err(RedeemRefusal::WrongNonce { next: row.next }));
    }
    let (Some(user_id), Some(user_session_id)) = (row.user_id, row.user_session_id) else {
        return Ok(Err(RedeemRefusal::UnknownToken));
    };
    Ok(Ok(Redeemed {
        user_id,
        user_session_id,
        last_sso_at: row.last_sso_at,
        signed_in_at: row.signed_in_at,
        target_id: row.target_id,
        hostname: row.hostname,
        next: row.next,
    }))
}

/// Whether one of `tokens` could still be redeemed. Only reads.
async fn any_minted<C: ConnectionTrait>(
    db: &C,
    tokens: &[String],
    now: OffsetDateTime,
) -> Result<bool, WarpgateError> {
    if tokens.is_empty() {
        return Ok(false);
    }
    Ok(HttpHandoff::Entity::find()
        .filter(HttpHandoff::Column::TokenHash.is_in(tokens.iter().map(|token| hash_secret(token))))
        .filter(HttpHandoff::Column::Expires.gt(now))
        .one(db)
        .await?
        .is_some())
}

/// The domain a cookie can be set for on `control_plane` and be sent to
/// `bound` as well: the longest one both names are in. `None` for an IP
/// address, or when they share less than two labels. Whether a browser takes
/// a cookie for it is not known here: it refuses one for a public suffix
/// (`co.uk`), and then the handoff does not complete ([`key_missing`]).
fn shared_domain(control_plane: &str, bound: &str) -> Option<String> {
    let domain = |host: &str| {
        let url = url::Url::parse(&format!("https://{host}")).ok()?;
        url.domain().map(ToOwned::to_owned)
    };
    let (control_plane, bound) = (domain(control_plane)?, domain(bound)?);
    let mut shared: Vec<&str> = control_plane
        .rsplit('.')
        .zip(bound.rsplit('.'))
        .take_while(|(ours, theirs)| ours == theirs && !ours.is_empty())
        .map(|(label, _)| label)
        .collect();
    if shared.len() < 2 {
        return None;
    }
    shared.reverse();
    Some(shared.join("."))
}

/// `token` as the half that goes into the address and the half that is its
/// key, for the cookie.
fn split_token(token: &str) -> Option<(&str, &str)> {
    token.split_at_checked(TOKEN_HALF)
}

/// The name of the cookie holding the key to `half`, a token's half in the
/// address.
fn key_cookie_name(half: &str) -> String {
    format!("{KEY_COOKIE_PREFIX}{}", hash_secret(half))
}

/// Whether a raw cookie name reads as one of a token's key, trimmed,
/// percent-decoded and in any letter case, as
/// [`crate::common::is_warpgate_cookie_name`] reads the others.
pub(crate) fn is_key_cookie_name(raw: &str) -> bool {
    let name = decoded_cookie_name(raw);
    name.trim()
        .get(..KEY_COOKIE_PREFIX.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(KEY_COOKIE_PREFIX))
}

/// The whole tokens `req` presents: the one in its query, or, for half a
/// token, that half joined with each key the browser sent for it. Empty when
/// there is no token, or no key to the half.
///
/// The `Cookie` headers are read here, not through the cookie jar: another
/// host of the shared domain can plant a cookie of the same name, and the jar
/// keeps only one.
fn presented_tokens(req: &Request, token: Option<&str>) -> Vec<String> {
    let Some(token) = token else {
        return vec![];
    };
    if token.len() != TOKEN_HALF {
        return vec![token.to_owned()];
    }
    let name = key_cookie_name(token);
    req.headers()
        .get_all(http::header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .filter_map(|pair| std::str::from_utf8(pair.trim_ascii()).ok())
        .filter_map(|pair| pair.strip_prefix(name.as_str())?.strip_prefix('='))
        .take(MAX_KEYS)
        .map(|key| format!("{token}{key}"))
        .collect()
}

/// Deletes expired handoffs; run with the session sweep.
pub async fn purge_expired<C: ConnectionTrait>(
    db: &C,
    now: OffsetDateTime,
) -> Result<u64, WarpgateError> {
    HttpHandoff::purge_expired(db, now).await
}

/// Whether `req` came in on a plain-HTTP loopback listener
/// (`http.plain_http_on_loopback`). A handoff needs `__Host-` cookies, which
/// a browser keeps over HTTPS only, so its routes are not found there,
/// whatever a forwarded protocol header says.
pub(crate) fn on_plain_http_listener(req: &Request) -> bool {
    req.data::<PlainHttpListener>()
        .is_some_and(|listener| listener.0)
}

/// Whether `req` is not a framed or embedded load: its `Sec-Fetch-Dest`, when
/// the browser sends one, is `document`. A browser too old to send it passes,
/// as it does the `Sec-Fetch-Mode` check of [`is_navigation_request`]: what a
/// framed handoff could be read from holds no whole token ([`split_token`]).
fn is_top_level_document(req: &Request) -> bool {
    req.headers()
        .get("sec-fetch-dest")
        .is_none_or(|dest| dest == "document")
}

/// The bound host's [`BEGIN_PATH`]: starts a sign-in from a host bound to a
/// target for a page the caller names. It opens the same handoff an unauthenticated navigation on that
/// host opens ([`crate::common::open_handoff`]), to return to the page in
/// [`BEGIN_NEXT_PARAM`], and changes nothing else: no session is written or
/// ended.
///
/// The host the handoff returns to is the target's configured binding
/// (`host_binding`), never one taken from the request: the request's host
/// only picks the target, as on every route. `next` must be a site-relative
/// path by the one check the SSO paths use
/// ([`crate::api::sso_provider_list::is_safe_redirect_target`]), and loses
/// any ticket in its query. On an unknown app name ([`crate::app_names`]) it
/// answers alike. Off both this route is not found; a
/// request that is not a top-level HTTPS navigation is refused (403), as is
/// a missing or unsafe `next` (400).
///
/// A top-level [`LOGIN_PARAM`] of exactly `password` is carried to
/// [`START_PATH`] ([`password_form_requested`]), which carries it to the
/// login page, so the password form shows there instead of auto-SSO. It
/// changes no check and grants nothing; any other use of the parameter is
/// ignored, not refused.
#[poem::handler]
pub async fn begin_endpoint(req: &Request) -> poem::Result<Response> {
    if on_plain_http_listener(req) {
        return Err(NotFoundError.into());
    }
    let GatewayPages::ControlPlane {
        control_plane,
        binding,
        opened_for,
    } = gateway_pages_for(req).await
    else {
        return Err(NotFoundError.into());
    };
    if !is_https_navigation(req) || !is_top_level_document(req) {
        return Ok(refusal(StatusCode::FORBIDDEN));
    }
    let next = query_value(req, BEGIN_NEXT_PARAM)
        .filter(|next| is_safe_redirect_target(next))
        .map(|next| without_ticket_query_param(&next));
    let Some(next) = next else {
        return Ok(refusal(StatusCode::BAD_REQUEST));
    };
    open_handoff(
        req,
        &control_plane,
        opened_for,
        &binding,
        &next,
        password_form_requested(req),
    )
    .await
    .ok_or_else(|| poem::Error::from_status(StatusCode::INTERNAL_SERVER_ERROR))
}

/// The control plane's [`START_PATH`]: mints a token for the challenge in the
/// query and sends the browser back to the bound host's [`REDEEM_PATH`].
///
/// Only a top-level navigation (one a browser says is framed is refused,
/// [`is_top_level_document`]) signed in by session (not a ticket or token)
/// gets a token, and only for an opened handoff whose target is still bound
/// to the handoff's hostname and which the user may use. Without one, the
/// target being gone, not shared with the user or never there, it gets one
/// page that does not say which ([`cannot_open_page`]). A browser not
/// signed in is sent to sign in, then back here, to the password form when
/// the request asks for it ([`password_form_requested`]).
#[poem::handler]
pub async fn start_endpoint(req: &Request, session: &Session) -> poem::Result<Response> {
    start(req, session).await.map(without_opener)
}

async fn start(req: &Request, session: &Session) -> poem::Result<Response> {
    if on_plain_http_listener(req) {
        return Err(NotFoundError.into());
    }
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;
    if !matches!(gateway_pages_for(req).await, GatewayPages::Here) {
        return Err(NotFoundError.into());
    }
    if !is_navigation_request(req) || !is_top_level_document(req) {
        return Ok(refusal(StatusCode::FORBIDDEN));
    }
    if !within_rate_limit(req, ctx.services(), Step::Start).await {
        return Ok(rate_limited());
    }
    let Some(challenge) = query_value(req, HANDOFF_CHALLENGE_PARAM) else {
        return Ok(refusal(StatusCode::BAD_REQUEST));
    };
    let signed_in = req
        .data::<AuthenticatedRequestContext>()
        .and_then(|actx| match &actx.auth {
            RequestAuthorization::Session(SessionAuthorization::User { user_id, username }) => actx
                .auth
                .as_full_user()
                .map(|full| (*user_id, username, full)),
            _ => None,
        });
    let Some((user_id, username, full)) = signed_in else {
        if req.data::<AuthenticatedRequestContext>().is_some() {
            // A ticket, an API token or a cluster peer: never a handoff.
            return Ok(refusal(StatusCode::FORBIDDEN));
        }
        return Ok(gateway_redirect_with(req, password_form_requested(req)));
    };
    let Some(user_session_id) = session.get_session_id() else {
        return Ok(refusal(StatusCode::FORBIDDEN));
    };
    let services = ctx.services();
    let now = OffsetDateTime::now_utc();
    let Some(row) = opened(&services.db, &challenge, now).await? else {
        return Ok(sign_in_too_slow());
    };
    // A stale control-plane sign-in mints nothing: the browser signs in
    // again, as on any control-plane page, and comes back here.
    let last_sso_at = session.get_last_sso_at();
    if is_session_step_up_stale(
        Some(&SessionAuthorization::User {
            user_id,
            username: String::new(),
        }),
        last_sso_at,
        http_step_up_interval(services).await,
        now,
    ) {
        force_step_up(req, session).await?;
        return Ok(gateway_redirect_with(req, password_form_requested(req)));
    }
    let target = match get_target_by_request_host(services, &row.hostname).await {
        Ok(target) => target
            .filter(|target| target.id == row.target_id && bound_to_host(target, &row.hostname)),
        // A refused binding serves nobody, and its own error would show that
        // the name is in use.
        Err(WarpgateError::InconsistentState(reason)) => {
            tracing::warn!(%reason, "Refused a handoff to a target whose host binding is refused");
            None
        }
        Err(error) => return Err(error.into()),
    };
    let Some(target) = target else {
        return Ok(cannot_open_page(username));
    };
    let identity = full.identity(crate::common::PROTOCOL_NAME);
    let origin = RequestOrigin {
        session_id: Some(user_session_id),
        client_ip: ctx.trusted_client_ip(req),
    };
    if services
        .authorize_target(&identity, target, origin)
        .await?
        .is_none()
    {
        return Ok(cannot_open_page(username));
    }
    // The shared stamp a target-host session is checked against: raised
    // here too, for a sign-in stamped before it was recorded.
    crate::step_up::raise_shared_stamp(session, &services.db, last_sso_at).await?;
    let Some(token) = mint(
        &services.db,
        &challenge,
        user_id,
        user_session_id,
        last_sso_at,
        crate::session_storage::session_signed_in_at(session),
        now,
    )
    .await?
    else {
        return Ok(sign_in_too_slow());
    };
    let shared = ctx
        .trusted_hostname(req)
        .and_then(|host| shared_domain(&host, &row.hostname));
    let (in_address, key_cookie) = match shared.zip(split_token(&token)) {
        Some((domain, (half, key))) => {
            let name = key_cookie_name(half);
            let cookie = format!(
                "{name}={key}; Domain={domain}; Path=/@warpgate{REDEEM_PATH}; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
                TOKEN_LIFETIME.as_secs()
            );
            (half, Some(cookie))
        }
        None => (token.as_str(), None),
    };
    let mut redeem = url::form_urlencoded::Serializer::new(format!("/@warpgate{REDEEM_PATH}?"));
    redeem.append_pair(HANDOFF_TOKEN_PARAM, in_address);
    let Some(location) = bound_host_return_url("https", &row.hostname, &redeem.finish()) else {
        return Err(NotFoundError.into());
    };
    let mut response = see_other(&location);
    if let Some(key_cookie) = key_cookie {
        response = response.header(http::header::SET_COOKIE, key_cookie);
    }
    Ok(response.finish())
}

/// The bound host's [`REDEEM_PATH`]: turns the token in the query into a
/// session that counts on this host for its target only
/// ([`crate::common::BoundSessionAuthorization`]), then sends the browser to
/// the page it started from.
///
/// A token refused by [`redeem`] that spent a handoff (one found and
/// deleted) clears the nonce cookie and leaves this host's browser session
/// as it is: any site can send a browser here with a token it minted for
/// itself, for this host or another, so that refusal proves nothing about
/// the session the browser already holds here. One that spent nothing
/// (never issued, already used, or no token at all) changes nothing. A
/// token [`redeem`] accepted, this browser's own handoff, is still refused
/// if its user, the user's access to the target or its user session is gone
/// by now, and that refusal never leaves a session stored for it: one for
/// a gone user or target access is refused before the browser session is
/// touched, and one for a gone user session, checked once the new session
/// is written, purges this host's browser session ([`complete_redeem`]).
/// Either refusal clears the nonce cookie. In every case the browser is
/// sent to the page the handoff was opened for when that is known, or this
/// host's root, where a browser without a session opens a new handoff: so
/// a tab whose nonce cookie another tab's handoff replaced simply tries
/// again.
/// That retry is marked ([`HANDOFF_RETRY_PARAM`]); a refusal of a handoff
/// opened for a marked page gets a 403 saying sign-in needs cookies. A
/// browser that spent nothing and already holds a session for this target on
/// this host is not retried: it goes back to the page unmarked. The marker
/// never reaches the target (the proxy strips it from the query).
///
/// Half a token without its key ([`split_token`]) is not tried again, as the
/// next one would go the same way: the browser is sent to this route without
/// it, where a 403 says what is missing ([`key_missing`]).
///
/// No answer leaves a token that still counts in the address it is given at.
/// Past the rate limit a token that can be redeemed still is, and only any
/// other gets the 429; a failure (a 5xx) is answered at this route's address
/// without the token.
///
/// On an unknown app name ([`crate::app_names`]) every token is refused, as a
/// target's host refuses one minted for another target.
#[poem::handler]
pub async fn redeem_endpoint(req: &Request, session: &Session) -> poem::Result<Response> {
    let answer = match redeem_request(req, session).await {
        Err(error)
            if error.status().is_server_error()
                && query_value(req, HANDOFF_TOKEN_PARAM).is_some() =>
        {
            tracing::error!(%error, "Could not redeem a target-host handoff");
            Ok(see_other(&format!("/@warpgate{REDEEM_PATH}")).finish())
        }
        answer => answer,
    };
    answer.map(without_opener)
}

async fn redeem_request(req: &Request, session: &Session) -> poem::Result<Response> {
    if on_plain_http_listener(req) {
        return Err(NotFoundError.into());
    }
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;
    let target = target_bound_to_request_host(&ctx, req)
        .await?
        .and_then(|target| host_binding(&target.options).map(|binding| (target, binding)));
    let (target, binding) = match target {
        Some((target, binding)) => (Some(target), binding),
        None => match request_app_name(&ctx, req).await {
            Some(name) => (None, name),
            None => return Err(NotFoundError.into()),
        },
    };
    let services = ctx.services();
    let token = query_value(req, HANDOFF_TOKEN_PARAM);
    let tokens = presented_tokens(req, token.as_deref());
    let now = OffsetDateTime::now_utc();
    // A token that counts was limited when it was minted (`Step::Start`), and
    // an answer without spending it would leave it in the address.
    if !within_rate_limit(req, services, Step::Redeem).await
        && !any_minted(&services.db, &tokens, now).await?
    {
        return Ok(rate_limited());
    }
    if token.is_none() && query_value(req, HANDOFF_RETRY_PARAM).is_some() {
        return Ok(key_missing());
    }
    let has_no_key = token.is_some() && tokens.is_empty();
    let nonce = <&CookieJar>::from_request_without_body(req)
        .await?
        .get(HANDOFF_COOKIE_NAME)
        .map(|cookie| cookie.value_str().to_owned());
    let mut redeemed = Err(RedeemRefusal::UnknownToken);
    for token in &tokens {
        redeemed = redeem(
            &services.db,
            token,
            target
                .as_ref()
                .map_or(HttpHandoff::NO_TARGET, |target| target.id),
            &binding,
            nonce.as_deref(),
            now,
        )
        .await?;
        if redeemed != Err(RedeemRefusal::UnknownToken) {
            break;
        }
    }
    let (outcome, spent, next) = match redeemed {
        Ok(redeemed) => {
            let next = redeemed.next.clone();
            let outcome = match &target {
                Some(target) => {
                    complete_redeem(req, &ctx, session, target, &binding, redeemed).await
                }
                None => Err("NoTarget".to_owned()),
            };
            (outcome, true, Some(next))
        }
        Err(refusal) => {
            let spent = refusal.spent_a_handoff();
            let next = match &refusal {
                RedeemRefusal::WrongNonce { next } => Some(next.clone()),
                _ => None,
            };
            let reason = if has_no_key {
                "MissingKey"
            } else {
                refusal.reason()
            };
            (Err(reason.to_owned()), spent, next)
        }
    };
    let mut response = match outcome {
        Ok(response) => response,
        Err(reason) => {
            match &target {
                Some(target) => {
                    tracing::warn!(target = %target.name, %reason, "Refused a target-host handoff");
                }
                None => count_opening(&binding),
            }
            let next = next.unwrap_or_else(|| "/".to_owned());
            // A browser that already holds a session for this target on this
            // host has nothing to retry: it goes back to the page unmarked.
            let here = target.as_ref().map(|target| (target.id, binding.as_str()));
            let signed_in_here = session
                .get_bound_auth()
                .is_some_and(|bound| bound.counts_on(here, &http::Method::GET, "/"));
            let retry = if signed_in_here {
                bound_host_return_url("https", &binding, &without_retry_marker(&next))
            } else if has_no_key {
                let path = format!("/@warpgate{REDEEM_PATH}");
                bound_host_return_url("https", &binding, &with_retry_marker(&path))
            } else {
                (!has_retry_marker(&next))
                    .then(|| bound_host_return_url("https", &binding, &with_retry_marker(&next)))
                    .flatten()
            };
            match retry {
                Some(location) => see_other(&location).finish(),
                None => cookies_needed(),
            }
        }
    };
    if !spent {
        return Ok(response);
    }
    response.headers_mut().append(
        http::header::SET_COOKIE,
        http::HeaderValue::from_str(&format!(
            "{HANDOFF_COOKIE_NAME}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
        ))
        .map_err(poem::error::InternalServerError)?,
    );
    Ok(response)
}

/// The checks and the session change after [`redeem`] accepted a token.
///
/// The user and the target access are checked before the session is
/// touched. The user session can only be checked on the session the token
/// names, so it is checked after that is written; if it, or anything after
/// the first write, fails, the browser session is purged, so a refusal
/// never leaves a stored session carrying the bound authorization.
async fn complete_redeem(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    session: &Session,
    target: &warpgate_common::Target,
    binding: &str,
    redeemed: Redeemed,
) -> Result<Response, String> {
    let services = ctx.services();
    let user = warpgate_db_entities::User::Entity::find_by_id(redeemed.user_id)
        .one(&services.db)
        .await
        .map_err(|error| error.to_string())?
        .ok_or("UnknownUser")?;
    if !services
        .config_provider
        .authorize_target_by_id(redeemed.user_id, target.id)
        .await
        .map_err(|error| error.to_string())?
    {
        services.audit_target_refused(
            &AuthStateUserInfo {
                id: user.id,
                username: user.username,
            },
            crate::common::PROTOCOL_NAME,
            target.id,
            &target.name,
            RequestOrigin {
                session_id: Some(redeemed.user_session_id),
                client_ip: ctx.trusted_client_ip(req),
            },
        );
        return Err("TargetAccess".to_owned());
    }
    let outcome = bind_session(req, ctx, session, target, binding, redeemed, user).await;
    if outcome.is_err() {
        session.purge();
    }
    outcome
}

/// The session change of [`complete_redeem`], and the user-session check
/// that needs it.
async fn bind_session(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    session: &Session,
    target: &warpgate_common::Target,
    binding: &str,
    redeemed: Redeemed,
    user: warpgate_db_entities::User::Model,
) -> Result<Response, String> {
    // A fresh browser session id, carrying nothing from before.
    session.clear();
    if let Some(rotation) = SessionRotation::for_request(req)
        .await
        .map_err(|error| error.to_string())?
    {
        rotation
            .apply(session)
            .await
            .map_err(|error| error.to_string())?;
    }
    session.set(SESSION_ID_SESSION_KEY, redeemed.user_session_id);
    if let Some(last_sso_at) = redeemed.last_sso_at {
        session.set_last_sso_at(last_sso_at);
    }
    if let Some(signed_in_at) = redeemed.signed_in_at {
        crate::session_storage::set_signed_in_at(session, signed_in_at);
    }
    session.set_bound_auth(BoundSessionAuthorization {
        user_id: user.id,
        username: user.username,
        target_id: target.id,
        hostname: binding.to_owned(),
    });
    // Only for what the target is told; the sign-out looks the login up.
    match crate::session_storage::stored_sso_login(&ctx.services().db, redeemed.user_session_id)
        .await
    {
        Ok(Some(login)) => session.set_bound_login_provider(login.into()),
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(%error, "Could not look up the SSO provider of a handed-off sign-in");
        }
    }
    // The user session must still be open, an HTTP one, and this user's.
    let store = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(req)
        .await
        .map_err(|error| error.to_string())?;
    store
        .lock()
        .await
        .handle_for_request(req, ctx)
        .await
        .map_err(|_| "UserSessionGone")?;
    let location = bound_host_return_url("https", binding, &without_retry_marker(&redeemed.next))
        .ok_or("BadNext")?;
    Ok(see_other(&location).finish())
}

/// Whether `next`, a page on a bound host, carries [`HANDOFF_RETRY_PARAM`]:
/// the handoff opened for it was already a retry.
fn has_retry_marker(next: &str) -> bool {
    next.split_once('?').is_some_and(|(_, query)| {
        url::form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key == HANDOFF_RETRY_PARAM)
    })
}

/// `next` with [`HANDOFF_RETRY_PARAM`] added to its query.
fn with_retry_marker(next: &str) -> String {
    let separator = if next.contains('?') { '&' } else { '?' };
    format!("{next}{separator}{HANDOFF_RETRY_PARAM}=1")
}

/// `next` without [`HANDOFF_RETRY_PARAM`]; the rest of its query is kept
/// exactly.
fn without_retry_marker(next: &str) -> String {
    let Some((path, query)) = next.split_once('?') else {
        return next.to_owned();
    };
    let query = query
        .split('&')
        .filter(|pair| {
            url::form_urlencoded::parse(pair.as_bytes())
                .next()
                .is_none_or(|(key, _)| key != HANDOFF_RETRY_PARAM)
        })
        .collect::<Vec<_>>()
        .join("&");
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    }
}

/// The refusal of a retried handoff that failed again: a browser that keeps
/// no cookie for this host would otherwise go round forever.
fn cookies_needed() -> Response {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(http::header::CACHE_CONTROL, "no-store")
        .content_type("text/plain; charset=utf-8")
        .body(COOKIES_NEEDED)
}

const COOKIES_NEEDED: &str =
    "Signing in to this site needs cookies. Allow cookies for this host, then reload the page.\n";

/// The refusal of half a token whose key the browser did not send: it keeps no
/// cookie for the domain this host shares with the control plane, or took
/// longer than [`TOKEN_LIFETIME`] to get here. Reloading this address helps
/// neither.
fn key_missing() -> Response {
    plain(StatusCode::FORBIDDEN, KEY_MISSING)
}

const KEY_MISSING: &str = "Signing in to this site did not complete. It needs cookies: allow them, then open the page you were going to again.\n";

/// The refusal of a handoff that is gone by the time the control plane would
/// mint it: most often a sign-in that took longer than [`OPEN_LIFETIME`].
/// Opening the page again starts a new handoff.
fn sign_in_too_slow() -> Response {
    plain(StatusCode::FORBIDDEN, SIGN_IN_TOO_SLOW)
}

const SIGN_IN_TOO_SLOW: &str =
    "Signing in took too long. Open the page you were going to again to continue.\n";

/// Whether the request's query asks for the login page's password form:
/// [`LOGIN_PARAM`] given once, with exactly [`LOGIN_PASSWORD_VALUE`]. Any
/// other value, a case variant, an empty value or a repeated parameter asks
/// for nothing.
fn password_form_requested(req: &Request) -> bool {
    let Some(query) = req.uri().query() else {
        return false;
    };
    let mut values = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| key == LOGIN_PARAM)
        .map(|(_, value)| value);
    matches!(
        (values.next(), values.next()),
        (Some(value), None) if value == LOGIN_PASSWORD_VALUE
    )
}

/// The first value of the query parameter `name`.
fn query_value(req: &Request, name: &str) -> Option<String> {
    url::form_urlencoded::parse(req.uri().query()?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty())
}

/// A 303 to `location` that leaks neither the address it came from nor a
/// cached copy of itself.
fn see_other(location: &str) -> poem::ResponseBuilder {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(http::header::LOCATION, location)
        .header(http::header::REFERRER_POLICY, "no-referrer")
        .header(http::header::CACHE_CONTROL, "no-store")
}

/// `response` cut off from the page that opened its window, if one did: a
/// page of the app that opened the handoff in a popup keeps no hold on it.
fn without_opener(mut response: Response) -> Response {
    response.headers_mut().insert(
        http::header::HeaderName::from_static("cross-origin-opener-policy"),
        http::HeaderValue::from_static("same-origin"),
    );
    response
}

fn refusal(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .header(http::header::CACHE_CONTROL, "no-store")
        .finish()
}

#[cfg(test)]
mod tests;
