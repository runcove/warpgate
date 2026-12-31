use std::sync::Arc;

use poem::session::Session;
use poem::web::Data;
use poem::web::cookie::CookieJar;
use poem::web::websocket::WebSocket;
use poem::{FromRequest, IntoResponse, Request, handler};
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::types::ToJSON;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::warn;
use uuid::Uuid;
use warpgate_admin::api::cluster_proxy::{
    Owner, ReparseForwardedResponse, forwarded_error, parse_forwarded_body,
    proxy_or_serve_pending_login,
};
use warpgate_admin::approvals::{Approver, PendingApproval, resolve_pending_approval};
use warpgate_common::auth::{ApprovalKind, AuthCredential, AuthResult, AuthState, CredentialKind};
use warpgate_common::{LoginRefusal, Secret, UserSessionId, WarpgateError};
use warpgate_common_http::auth::{AuthenticatedRequestContext, UnauthenticatedRequestContext};
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_common_http::{LoginWatch, RequestAuthorization, SessionAuthorization};
use warpgate_core::approvals::{ApprovalDecision, ApprovalScope};
use warpgate_core::auth::submit_credential;
use warpgate_core::cluster::{ClusterNotification, refresh_notification_stream};
use warpgate_core::{ConfigProvider, Services};
use warpgate_db_entities::{Parameters, SessionApprovalRequest as SAR, UserSession};

use super::common::{emit_unknown_authentication_failed_event, local_logout_disabled, logout};
use crate::api::auth_scheme::{AuthedSession, WebSessionUser};
use crate::app_names::is_session_for;
use crate::common::{
    LoginProvider, SessionExt, authorize_session, get_auth_state_for_request,
    get_or_create_auth_state_for_request, session_id_for_login,
};
use crate::middleware::target_bound_to_request_host;
use crate::session::SessionStore;
use crate::session_storage::{LoginSnapshot, SharedSessionStorage};
use crate::step_up::{StepUpSessionExt, needs_fresh_sign_in};
pub struct Api;

#[derive(Object)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Object)]
struct OtpLoginRequest {
    otp: String,
}

#[derive(Enum)]
enum ApiAuthState {
    NotStarted,
    Failed,
    PasswordNeeded,
    OtpNeeded,
    SsoNeeded,
    WebUserApprovalNeeded,
    PublicKeyNeeded,
    Success,
    IpBlocked,
    UserLocked,
    IpRejected,
}

#[derive(Object)]
struct LoginFailureResponse {
    state: ApiAuthState,
    /// True when the credential the client just submitted was rejected
    /// (as opposed to merely needing another factor). Lets the UI show an
    /// "incorrect credentials" message and avoid auto-advancing to another
    /// authentication method.
    credential_rejected: bool,
}

impl From<LoginRefusal> for LoginResponse {
    fn from(refusal: LoginRefusal) -> Self {
        Self::Failure(Json(LoginFailureResponse::state(match refusal {
            LoginRefusal::IpBlocked => ApiAuthState::IpBlocked,
            LoginRefusal::UserLocked => ApiAuthState::UserLocked,
        })))
    }
}

impl LoginFailureResponse {
    /// A failure that is not caused by an invalid credential (e.g. blocked IP,
    /// locked user, or simply a credential still being required).
    const fn state(state: ApiAuthState) -> Self {
        Self {
            state,
            credential_rejected: false,
        }
    }

    /// A failure caused by the client submitting an invalid credential.
    const fn credential_rejected(state: ApiAuthState) -> Self {
        Self {
            state,
            credential_rejected: true,
        }
    }
}

#[derive(ApiResponse)]
enum LoginResponse {
    #[oai(status = 201)]
    Success,

    #[oai(status = 401)]
    Failure(Json<LoginFailureResponse>),
}

#[derive(ApiResponse)]
enum LogoutResponse {
    #[oai(status = 201)]
    Success,

    #[oai(status = 403)]
    LocalLogoutDisabled,
}

#[derive(Object)]
struct AuthStateResponseInternal {
    pub id: String,
    pub protocol: String,
    pub address: Option<String>,
    pub started: OffsetDateTime,
    pub state: ApiAuthState,
    pub identification_string: String,
    /// When web-approval caching is enabled, the caching window in seconds;
    /// `None` when caching is disabled.
    pub web_approval_caching_grace_seconds: Option<i64>,
    /// Set when this session must sign in again before it can approve the
    /// request. Only on a single request (`get_auth_state`), not in the list.
    pub fresh_sign_in: Option<FreshSignIn>,
}

/// The session's sign-in is too old to approve this request.
#[derive(Object)]
struct FreshSignIn {
    /// The SSO provider the session signed in with, when it is known.
    pub sso_provider: Option<String>,
}

#[derive(Object)]
struct ApproveAuthRequest {
    scope: ApprovalScope,
}

#[derive(ApiResponse)]
enum ApprovalActionResponse {
    #[oai(status = 200)]
    Ok,
    #[oai(status = 404)]
    NotFound,
    /// Nothing was recorded: this session must sign in again first
    #[oai(status = 409)]
    FreshSignInNeeded(Json<FreshSignIn>),
}

#[derive(ApiResponse)]
enum AuthStateListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AuthStateResponseInternal>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AuthStateResponse {
    #[oai(status = 200)]
    Ok(Json<AuthStateResponseInternal>),
    #[oai(status = 404)]
    NotFound,
}

const PREFERRED_NEED_CRED_ORDER: &[CredentialKind] = &[
    CredentialKind::PublicKey,
    CredentialKind::Password,
    CredentialKind::Totp,
    CredentialKind::Sso,
    CredentialKind::WebUserApproval,
];

impl From<AuthResult> for ApiAuthState {
    fn from(state: AuthResult) -> Self {
        match state {
            AuthResult::Rejected => Self::Failed,
            AuthResult::Need(kinds) => {
                let kind = PREFERRED_NEED_CRED_ORDER
                    .iter()
                    .find(|x| kinds.contains(x))
                    .or_else(|| kinds.iter().next());
                match kind {
                    Some(CredentialKind::Password) => Self::PasswordNeeded,
                    Some(CredentialKind::Totp) => Self::OtpNeeded,
                    Some(CredentialKind::Sso) => Self::SsoNeeded,
                    Some(CredentialKind::WebUserApproval) => Self::WebUserApprovalNeeded,
                    Some(CredentialKind::PublicKey) => Self::PublicKeyNeeded,
                    Some(CredentialKind::Certificate) => {
                        // Certificate authentication is not supported for HTTP protocol
                        // This credential type is primarily for Kubernetes
                        Self::Failed
                    }
                    None => Self::Failed,
                }
            }
            AuthResult::Accepted { .. } => Self::Success,
        }
    }
}

#[OpenApi]
impl Api {
    #[oai(path = "/auth/login", method = "post", operation_id = "login")]
    async fn api_auth_login(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        body: Json<LoginRequest>,
    ) -> poem::Result<LoginResponse> {
        on_login_owner(req, session, &ctx, Some(&body.to_json()), || {
            serve_login(req, &ctx, &body)
        })
        .await
    }

    #[oai(path = "/auth/otp", method = "post", operation_id = "otpLogin")]
    async fn api_auth_otp_login(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        body: Json<OtpLoginRequest>,
    ) -> poem::Result<LoginResponse> {
        on_login_owner(req, session, &ctx, Some(&body.to_json()), || {
            serve_otp_login(req, &ctx, &body.otp)
        })
        .await
    }

    #[oai(path = "/auth/logout", method = "post", operation_id = "logout")]
    async fn api_auth_logout(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        session_middleware: Data<&Arc<Mutex<SessionStore>>>,
    ) -> poem::Result<LogoutResponse> {
        // On a target's own host only a session given for that host is signed
        // out. Any other cookie value arriving there, the control plane's
        // included, is not this host's to end.
        if let Some(target) = target_bound_to_request_host(&ctx, req).await?
            && !is_session_for(session, &target)
        {
            return Ok(LogoutResponse::Success);
        }
        // A target-host session ends only itself: the user session it shares
        // with the control-plane sign-in stays (see `crate::handoff`), even
        // when the session also carries an authorization.
        if session.get_bound_auth().is_some() {
            session.purge();
            return Ok(LogoutResponse::Success);
        }
        if let Some(login) = session.get_sso_login_state().map(LoginProvider::from)
            && local_logout_disabled(&login, &*ctx.services().config.lock().await)
        {
            return Ok(LogoutResponse::LocalLogoutDisabled);
        }
        logout(session, session_middleware.0, ctx.services()).await;
        Ok(LogoutResponse::Success)
    }

    #[oai(
        path = "/auth/state",
        method = "get",
        operation_id = "get_default_auth_state"
    )]
    async fn api_default_auth_state(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<AuthStateResponse> {
        on_login_owner(req, session, &ctx, None::<&()>, || async {
            let services = ctx.services();
            let Some(state_arc) = get_auth_state_for_request(req, &ctx).await? else {
                return Ok(AuthStateResponse::NotFound);
            };
            serialize_auth_state_inner(state_arc, services)
                .await
                .map(Json)
                .map(AuthStateResponse::Ok)
        })
        .await
    }

    #[oai(
        path = "/auth/state",
        method = "delete",
        operation_id = "cancel_default_auth"
    )]
    async fn api_cancel_default_auth(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<AuthStateResponse> {
        on_login_owner(req, session, &ctx, None::<&()>, || async {
            let services = ctx.services();
            let Some(state_arc) = get_auth_state_for_request(req, &ctx).await? else {
                return Ok(AuthStateResponse::NotFound);
            };
            // Rejected first, so anything waiting on the state sees the outcome
            // before it is dropped.
            state_arc.lock().await.reject();
            if let Some(session_id) = session.get_session_id() {
                services
                    .auth_state_store
                    .lock()
                    .await
                    .remove_if_same(&session_id, &state_arc);
            }

            serialize_auth_state_inner(state_arc, services)
                .await
                .map(Json)
                .map(AuthStateResponse::Ok)
        })
        .await
    }

    #[oai(
        path = "/auth/web-auth-requests",
        method = "get",
        operation_id = "get_web_auth_requests"
    )]
    async fn get_web_auth_requests(
        &self,
        ctx: AuthedSession,
    ) -> poem::Result<AuthStateListResponse> {
        let services = ctx.services();

        let RequestAuthorization::Session(SessionAuthorization::User { user_id, .. }) = &ctx.auth
        else {
            return Ok(AuthStateListResponse::NotFound);
        };

        let requests = SAR::Entity::find()
            .filter(SAR::Column::UserId.eq(*user_id))
            .filter(SAR::Column::Kind.eq(ApprovalKind::User))
            .filter(SAR::Column::Status.eq(SAR::ApprovalRequestStatus::Pending))
            .order_by_asc(SAR::Column::Started)
            .all(&services.db)
            .await
            .map_err(WarpgateError::from)?;

        let mut results = vec![];
        for request in requests {
            results.push(request_to_auth_state(services, request).await?);
        }

        Ok(AuthStateListResponse::Ok(Json(results)))
    }

    #[oai(
        path = "/auth/state/:id",
        method = "get",
        operation_id = "get_auth_state"
    )]
    async fn api_auth_state(
        &self,
        session: &Session,
        ctx: AuthedSession,
        Path(id): Path<UserSessionId>,
    ) -> poem::Result<AuthStateResponse> {
        let Some(user) = ctx.auth.as_full_user() else {
            return Ok(AuthStateResponse::NotFound);
        };

        match SAR::find_user_approval(&ctx.services().db, user.user_id(), id).await? {
            Some(row) => {
                let fresh_sign_in = fresh_sign_in_for(ctx.services(), session, &row.protocol).await;
                let state = request_to_auth_state(ctx.services(), row).await?;
                Ok(AuthStateResponse::Ok(Json(AuthStateResponseInternal {
                    fresh_sign_in,
                    ..state
                })))
            }
            None => Ok(AuthStateResponse::NotFound),
        }
    }

    #[oai(
        path = "/auth/state/:id/approve",
        method = "post",
        operation_id = "approve_auth"
    )]
    async fn api_approve_auth(
        &self,
        session: &Session,
        ctx: WebSessionUser,
        id: Path<Uuid>,
        body: Json<ApproveAuthRequest>,
    ) -> poem::Result<ApprovalActionResponse> {
        // The approving session's own SSO stamp travels with the decision: an
        // SSH step-up is met by it only when it is fresh. An approval from a
        // session whose stamp is too old for that is refused and not recorded
        // (`needs_fresh_sign_in`); one without a stamp can approve a login but
        // never vouch for a key.
        resolve_own_approval(
            &ctx,
            UserSessionId(*id),
            ApprovalDecision::Approved(body.scope),
            Some(session),
        )
        .await
    }

    #[oai(
        path = "/auth/state/:id/reject",
        method = "post",
        operation_id = "reject_auth"
    )]
    async fn api_reject_auth(
        &self,
        ctx: AuthedSession,
        id: Path<Uuid>,
    ) -> poem::Result<ApprovalActionResponse> {
        resolve_own_approval(&ctx, UserSessionId(*id), ApprovalDecision::Rejected, None).await
    }
}

/// Records the user's decision on their own pending approval — on the request
/// row, wherever the click lands: the row is written before the request's id
/// is announced anywhere, so it is always there to decide on, and the node
/// holding the login reads the decision back. When that node is this one, the
/// decision is delivered on the spot rather than left to the sweep's next
/// tick.
async fn resolve_own_approval(
    ctx: &AuthenticatedRequestContext,
    session_id: UserSessionId,
    decision: ApprovalDecision,
    approver_session: Option<&Session>,
) -> poem::Result<ApprovalActionResponse> {
    let Some(user) = ctx.auth.as_full_user() else {
        return Ok(ApprovalActionResponse::NotFound);
    };

    let Some(row) = SAR::find_user_approval(&ctx.services().db, user.user_id(), session_id).await?
    else {
        return Ok(ApprovalActionResponse::NotFound);
    };
    let protocol = row.protocol.clone();
    let Some(pending) = PendingApproval::parse(ctx, row).await? else {
        return Ok(ApprovalActionResponse::NotFound);
    };
    if let (ApprovalDecision::Approved(_), Some(session)) = (&decision, approver_session)
        && let Some(needed) = fresh_sign_in_for(ctx.services(), session, &protocol).await
    {
        return Ok(ApprovalActionResponse::FreshSignInNeeded(Json(needed)));
    }

    if !resolve_pending_approval(
        ctx,
        Approver::TheUserThemselves,
        pending,
        decision,
        approver_session.and_then(StepUpSessionExt::get_last_sso_at),
    )
    .await?
    {
        return Ok(ApprovalActionResponse::NotFound);
    }

    // Best-effort: the decision is recorded, and the sweep delivers within a
    // tick to whichever node holds the login — this only spares a login held
    // *here* that wait.
    if let Err(error) = ctx
        .services()
        .apply_recorded_user_decision(&session_id)
        .await
    {
        warn!(%error, %session_id, "Failed to deliver a freshly recorded approval");
    }
    Ok(ApprovalActionResponse::Ok)
}

/// What the browser session has to do before it can approve a login over
/// `protocol`, if anything ([`needs_fresh_sign_in`]).
async fn fresh_sign_in_for(
    services: &Services,
    session: &Session,
    protocol: &str,
) -> Option<FreshSignIn> {
    let ssh_interval = services
        .config
        .lock()
        .await
        .store
        .step_up_interval
        .as_ref()
        .and_then(|s| s.ssh);
    needs_fresh_sign_in(
        protocol,
        session.get_last_sso_at(),
        ssh_interval,
        OffsetDateTime::now_utc(),
    )
    .then(|| FreshSignIn {
        sso_provider: session.get_sso_login_state().map(|state| state.provider),
    })
}

/// The password step of a login, on the node that owns the browser session.
async fn serve_login(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    body: &LoginRequest,
) -> poem::Result<LoginResponse> {
    let services = ctx.services();
    let client_ip = get_client_ip_addr(req, services).await;

    // Runs before the disabled-password branch, which counts a failed attempt
    match services
        .login_protection
        .ensure_login_allowed(client_ip, &body.username)
        .await
    {
        Err(WarpgateError::LoginRefused(refusal)) => return Ok(refusal.into()),
        other => other?,
    }

    // Password login can be disabled globally (e.g. SSO-only deployments).
    if ctx.parameters().await?.password_login_mode == Parameters::PasswordLoginMode::Disabled {
        warn!(username = %body.username, "Password login attempt while disabled");
        if let Some(ip) = client_ip {
            services
                .login_protection
                .note_failed_login(ip, &body.username, crate::common::PROTOCOL_NAME, "password")
                .await;
        }
        return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
            ApiAuthState::Failed,
        ))));
    }

    let state_arc = match get_or_create_auth_state_for_request(
        req,
        &body.username,
        ctx,
        Some("password"),
    )
    .await
    {
        Err(WarpgateError::UserNotFound(_)) => {
            let session_id = session_id_for_login(req, ctx).await?;
            emit_unknown_authentication_failed_event(
                session_id,
                client_ip,
                &body.username,
                "password",
                "unknown user",
            );
            return Ok(LoginResponse::Failure(Json(
                LoginFailureResponse::credential_rejected(ApiAuthState::Failed),
            )));
        }
        Err(WarpgateError::IpAddrNotAllowed(..)) => {
            let session_id = session_id_for_login(req, ctx).await?;
            emit_unknown_authentication_failed_event(
                session_id,
                client_ip,
                &body.username,
                "password",
                "IP address not allowed",
            );
            return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
                ApiAuthState::IpRejected,
            ))));
        }
        // The attempt could not be counted. It is answered as for a user who
        // exists, and logged as any other for a name nobody has.
        Err(error @ WarpgateError::DatabaseError(_)) => {
            if let Ok(None) = services.config_provider.resolve_user(&body.username).await
                && let Ok(session_id) = session_id_for_login(req, ctx).await
            {
                emit_unknown_authentication_failed_event(
                    session_id,
                    client_ip,
                    &body.username,
                    "password",
                    "unknown user",
                );
            }
            return Err(error.into());
        }
        x => x,
    }?;
    let mut state = state_arc.lock().await;
    submit_and_finalize(
        req,
        ctx,
        &mut state,
        AuthCredential::Password(Secret::new(body.password.clone())),
    )
    .await
}

/// The shared tail of every login step: submits the credential and applies the
/// one login-outcome policy — authorize the browser session and clear failed
/// attempts on success; report a login-protection refusal as its own state;
/// and mask an overall-`Accepted` state left by an invalid extra credential as
/// a failure to the client.
async fn submit_and_finalize(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    state: &mut warpgate_common::auth::AuthState,
    credential: AuthCredential,
) -> poem::Result<LoginResponse> {
    let services = ctx.services();
    let client_ip = get_client_ip_addr(req, services).await;

    let outcome = match submit_credential(
        state,
        credential,
        services.config_provider.as_ref(),
        &services.login_protection,
    )
    .await
    {
        Err(WarpgateError::LoginRefused(refusal)) => return Ok(refusal.into()),
        other => other?,
    };

    match outcome.into_accepted() {
        Ok(user_info) => {
            let user_id = user_info.id;
            let username = user_info.username.clone();
            match authorize_session(req, ctx, user_info).await {
                Ok(()) => {}
                // The user was removed or renamed, or their allowed ranges
                // changed to leave this address out, while the sign-in was in progress.
                Err(WarpgateError::UserNoLongerAdmitted) => {
                    return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
                        ApiAuthState::Failed,
                    ))));
                }
                Err(error) => return Err(error.into()),
            }
            state.emit_authenticated_event_once();
            // SSO may have been an earlier factor of this sign-in
            if let Some(login) = state.sso_login() {
                services.record_accepted_sso_login(user_id, login).await;
            }
            if let Some(ip) = client_ip {
                let _ = services
                    .login_protection
                    .clear_failed_attempts(&ip, &username)
                    .await;
            }
            Ok(LoginResponse::Success)
        }
        Err(rejection) => Ok(LoginResponse::Failure(Json(LoginFailureResponse {
            state: match rejection.state {
                AuthResult::Accepted { .. } => ApiAuthState::Failed,
                other => other.into(),
            },
            credential_rejected: rejection.credential_rejected,
        }))),
    }
}

/// The OTP step of a login, on the node that owns the browser session.
async fn serve_otp_login(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    otp: &str,
) -> poem::Result<LoginResponse> {
    let Some(state_arc) = get_auth_state_for_request(req, ctx).await? else {
        return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
            ApiAuthState::NotStarted,
        ))));
    };

    let mut state = state_arc.lock().await;

    submit_and_finalize(
        req,
        ctx,
        &mut state,
        AuthCredential::Otp(otp.to_owned().into()),
    )
    .await
}

/// The owner of an auth state: auth states are keyed by session id and held
/// only in memory on the node that created them, and the `user_sessions` row
/// records that node (`auth_state_node_id`, stamped at state creation). Rows
/// written before the stamp existed fall back to the session's lifecycle node.
/// An unknown session or a gone owner node both resolve to `Local`, where the
/// store lookup then reports not-found and the caller retries.
async fn auth_state_owner(
    ctx: &UnauthenticatedRequestContext,
    id: Option<UserSessionId>,
) -> poem::Result<Owner> {
    let Some(id) = id else {
        return Ok(Owner::Local);
    };
    let Some(session) = UserSession::Entity::find_by_id(id)
        .one(&ctx.services().db)
        .await
        .map_err(poem::error::InternalServerError)?
    else {
        return Ok(Owner::Local);
    };
    ctx.services()
        .cluster
        .owner(session.auth_state_node_id.or(session.node_id))
        .await
        .map_err(Into::into)
}

/// Runs a login step (OTP submit, state poll, cancel) for this request's own
/// browser session on the node that owns that session's in-progress login,
/// forwarding the request there when that is another node.
async fn on_login_owner<F, Fut, B: Serialize, R: ReparseForwardedResponse>(
    req: &Request,
    session: &Session,
    ctx: &UnauthenticatedRequestContext,
    body: Option<&B>,
    serve_local: F,
) -> poem::Result<R>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    let owner = auth_state_owner(ctx, session.get_session_id()).await?;
    run_login_step(req, session, owner, move |owner| {
        proxy_or_serve_pending_login(ctx, req, owner, body, serve_local)
    })
    .await
}

/// [`on_login_owner`] once the owner is known: runs `step` against it - the
/// forward to a peer, or the local login step - and after a forward adopts what
/// the peer stored, rotating the cookie id with upstream's `SessionRotation`
/// if the step logged the browser in ([`LoginSnapshot::login_changed_to`]).
/// Separate from the owner lookup only so a test can drive it with a stand-in
/// peer.
async fn run_login_step<S, Fut, R>(
    req: &Request,
    session: &Session,
    owner: Owner,
    step: S,
) -> poem::Result<R>
where
    S: FnOnce(Owner) -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    let forwarded = matches!(owner, Owner::Remote(_));
    let before_hop = LoginSnapshot::of(session);
    let result = step(owner).await;

    if forwarded {
        // The peer acts on the same browser session - and on success writes the
        // authorization into it - so take its version over the copy this node
        // has been holding since before the hop. If that logged the session
        // in, the cookie is rotated _here_, since cookies set by a forwarded
        // request are not passed back to the client.
        let jar = <&CookieJar>::from_request_without_body(req).await?;
        let storage = Data::<&SharedSessionStorage>::from_request_without_body(req).await?;
        storage
            .adopt_stored(crate::common::storage_session_id(jar), session)
            .await?;

        if before_hop.login_changed_to(&LoginSnapshot::of(session))
            && let Some(rotation) = crate::common::SessionRotation::for_request(req).await?
        {
            rotation.apply(session).await?;
        }
    }

    result
}

impl ReparseForwardedResponse for LoginResponse {
    async fn reparse_forwarded_response(response: poem::Response) -> poem::Result<Self> {
        match response.status() {
            http::StatusCode::CREATED => Ok(Self::Success),
            http::StatusCode::UNAUTHORIZED => {
                Ok(Self::Failure(Json(parse_forwarded_body(response).await?)))
            }
            _ => Err(forwarded_error(response).await),
        }
    }
}

impl ReparseForwardedResponse for AuthStateResponse {
    async fn reparse_forwarded_response(response: poem::Response) -> poem::Result<Self> {
        match response.status() {
            http::StatusCode::NOT_FOUND => Ok(Self::NotFound),
            http::StatusCode::OK => Ok(Self::Ok(Json(parse_forwarded_body(response).await?))),
            _ => Err(forwarded_error(response).await),
        }
    }
}

/// Renders an approval request row into the approval-page response, purely from
/// row fields, so any node can serve it without holding the login.
async fn request_to_auth_state(
    services: &Services,
    request: SAR::Model,
) -> poem::Result<AuthStateResponseInternal> {
    let web_approval_caching_grace_seconds = services
        .web_approval_grace_period()
        .await?
        .and_then(|d| i64::try_from(d.as_secs()).ok());
    Ok(AuthStateResponseInternal {
        id: request.session_id.to_string(),
        protocol: request.protocol,
        address: request.remote_address,
        started: request.started,
        state: ApiAuthState::WebUserApprovalNeeded,
        // Only user-approval rows reach here (both lookups filter on the kind),
        // and those always carry the code the user reads back.
        identification_string: request.identification_string.unwrap_or_default(),
        web_approval_caching_grace_seconds,
        fresh_sign_in: None,
    })
}

async fn serialize_auth_state_inner(
    state_arc: Arc<Mutex<AuthState>>,
    services: &Services,
) -> poem::Result<AuthStateResponseInternal> {
    let state = state_arc.lock().await;

    // Clone the session state handle under a brief session-store lock, then
    // release it before locking the per-session mutex, so we never hold the
    // session state store lock across another lock acquisition.
    let session_state = {
        let session_state_store = services.state.lock().await;
        session_state_store
            .user_sessions
            .get(state.session_id())
            .cloned()
    };

    let peer_addr = match session_state {
        Some(x) => x.lock().await.remote_address,
        None => None,
    };

    let web_approval_caching_grace_seconds = services
        .web_approval_grace_period()
        .await?
        .and_then(|d| i64::try_from(d.as_secs()).ok());

    Ok(AuthStateResponseInternal {
        id: state.session_id().to_string(),
        protocol: state.protocol().to_string(),
        address: peer_addr.map(|x| x.ip().to_string()),
        started: *state.started(),
        state: state.verify().into(),
        identification_string: state.identification_string().to_owned(),
        web_approval_caching_grace_seconds,
        fresh_sign_in: None,
    })
}

#[handler]
pub async fn api_get_web_auth_requests_stream(
    ws: WebSocket,
    Data(ctx): Data<&AuthenticatedRequestContext>,
    req: &Request,
) -> poem::Result<impl IntoResponse> {
    let RequestAuthorization::Session(SessionAuthorization::User { user_id, .. }) = &ctx.auth
    else {
        let message = "Only session-based user auth is supported for this endpoint";
        return Err(anyhow::anyhow!(message).into());
    };
    let user_id = *user_id;

    let mut login = LoginWatch::start(req, ctx).await?.passive();
    Ok(refresh_notification_stream(
        ws,
        ctx.services().cluster.subscribe(),
        move || async move { login.ended().await },
        move |msg| match msg {
            ClusterNotification::WebAuthRequested {
                session_id,
                user_id: requester,
            } if requester == user_id => Some(session_id.to_string()),
            _ => None,
        },
    ))
}

#[cfg(test)]
mod tests {
    //! [`run_login_step`] driven under a session middleware over the shared
    //! table. A step another node owns is forwarded to a stand-in peer, which
    //! serves it with the browser's cookie the way a real peer does and stores
    //! the login, and the cookie the browser gets back must then be a new one.
    //! A step this node owns is served here and its login kept as served.
    use poem::endpoint::BoxEndpoint;
    use poem::http::StatusCode;
    use poem::session::{ServerSession, SessionStorage};
    use poem::test::{TestClient, TestResponse};
    use poem::{Endpoint, EndpointExt, Route, post};
    use poem_openapi::OpenApiService;
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ConnectionTrait, DatabaseConnection};
    use warpgate_common::UserId;
    use warpgate_core::cluster::RemoteNode;
    use warpgate_core::recordings::test_support::log_events;

    use super::*;
    use crate::session::SESSION_ID_SESSION_KEY;
    use crate::test_db::{insert_user, memory_db, services};

    const ALICE: UserId = UserId(Uuid::from_u128(1));

    async fn insert_user_session(db: &DatabaseConnection) -> UserSessionId {
        let id = UserSessionId(Uuid::new_v4());
        UserSession::Entity::insert(UserSession::ActiveModel {
            id: Set(id),
            username: Set(None),
            user_id: Set(None),
            remote_address: Set("127.0.0.1:443".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("HTTP".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
            opened_from: Set(None),
            closed: Set(None),
        })
        .exec(db)
        .await
        .unwrap();
        id
    }

    /// A node's session middleware over the shared table, with the session
    /// cookie config production uses. Production also gives the cookie a max
    /// age and its host attributes, which these tests neither add nor assert:
    /// they compare cookie values only.
    fn node(routes: Route, storage: SharedSessionStorage) -> impl Endpoint {
        routes.data(storage.clone()).with(ServerSession::new(
            crate::common::session_cookie_config(),
            storage,
        ))
    }

    fn cookie_pair(resp: &TestResponse) -> Option<String> {
        resp.0
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(ToOwned::to_owned)
    }

    /// Starts a login on the browser session: its user session, no login yet.
    #[handler]
    fn start(session: &Session, user_session: Data<&UserSessionId>) -> String {
        session.set(SESSION_ID_SESSION_KEY, *user_session.0);
        "started".into()
    }

    /// The peer's side of the forwarded step: it logs the browser session in.
    #[handler]
    fn peer_step(session: &Session) -> String {
        session.set_auth(SessionAuthorization::User {
            user_id: ALICE,
            username: "alice".into(),
        });
        "logged in".into()
    }

    type Peer = Arc<TestClient<BoxEndpoint<'static>>>;

    /// This node's login step, owned by another node: forwarded, with the
    /// browser's cookie, to the stand-in peer.
    #[handler]
    async fn step(req: &Request, session: &Session, peer: Data<&Peer>) -> poem::Result<String> {
        let cookie = req
            .header("cookie")
            .expect("the browser sent its cookie")
            .to_owned();
        let owner = Owner::Remote(RemoteNode {
            address: "peer.invalid:8888".into(),
            tls_spki_sha256: None,
        });
        run_login_step(req, session, owner, |owner| async move {
            assert!(
                matches!(owner, Owner::Remote(_)),
                "the step was not forwarded"
            );
            let resp = peer.0.post("/step").header("cookie", cookie).send().await;
            resp.assert_status_is_ok();
            Ok(resp.0.into_body().into_string().await.unwrap())
        })
        .await
    }

    /// This node's login step, owned by this node: served here, logging the
    /// browser session in.
    #[handler]
    async fn local_step(req: &Request, session: &Session) -> poem::Result<String> {
        run_login_step(req, session, Owner::Local, |owner| async move {
            assert!(
                matches!(owner, Owner::Local),
                "the step was not served locally"
            );
            session.set_auth(SessionAuthorization::User {
                user_id: ALICE,
                username: "alice".into(),
            });
            Ok("logged in".to_string())
        })
        .await
    }

    /// The browser session stored under the cookie `pair` (`name=id`).
    async fn stored_session(storage: &SharedSessionStorage, pair: &str) -> Session {
        let (_, id) = pair.split_once('=').unwrap();
        let session = Session::default();
        let entries = storage
            .load_session(id)
            .await
            .unwrap()
            .expect("no browser session is stored under the cookie");
        for (key, value) in entries {
            session.set(&key, value);
        }
        session
    }

    #[tokio::test]
    async fn a_forwarded_login_step_rotates_the_cookie_id() {
        let db = memory_db().await;
        let user_session = insert_user_session(&db).await;
        // Two nodes on one database, each with its own storage, as in a cluster.
        let peer: Peer = Arc::new(TestClient::new(
            node(
                Route::new().at("/step", post(peer_step)),
                SharedSessionStorage::new(db.clone()),
            )
            .map_to_response()
            .boxed(),
        ));
        let storage = SharedSessionStorage::new(db.clone());
        let cli = TestClient::new(node(
            Route::new()
                .at("/start", post(start.data(user_session)))
                .at("/step", post(step.data(peer))),
            storage.clone(),
        ));

        let resp = cli.post("/start").send().await;
        resp.assert_status_is_ok();
        let before = cookie_pair(&resp).expect("the login was given a cookie");

        let resp = cli.post("/step").header("cookie", &before).send().await;
        resp.assert_status_is_ok();
        let after = cookie_pair(&resp).expect("no new cookie after the forwarded login");
        assert_ne!(after, before);

        // The pre-login id is retired, the login's user session is still
        // open (removing the old id first would have ended it, being its only
        // backing), and the new id carries the login.
        let (_, before_id) = before.split_once('=').unwrap();
        assert!(storage.load_session(before_id).await.unwrap().is_none());
        let parent = UserSession::Entity::find_by_id(user_session)
            .one(&db)
            .await
            .unwrap()
            .expect("the login's user session row is gone");
        assert!(
            parent.ended.is_none(),
            "the rotation ended the login's user session"
        );
        let session = stored_session(&storage, &after).await;
        assert_eq!(session.get_auth().map(|auth| auth.user_id()), Some(ALICE));
        assert_eq!(session.get_session_id(), Some(user_session));
    }

    /// A login step this node owns keeps the login it wrote: nothing is
    /// adopted from storage after it, which would replace that login with the
    /// stored pre-login row.
    #[tokio::test]
    async fn a_local_login_step_keeps_its_login() {
        let db = memory_db().await;
        let user_session = insert_user_session(&db).await;
        let storage = SharedSessionStorage::new(db.clone());
        let cli = TestClient::new(node(
            Route::new()
                .at("/start", post(start.data(user_session)))
                .at("/step", post(local_step)),
            storage.clone(),
        ));

        let resp = cli.post("/start").send().await;
        resp.assert_status_is_ok();
        let before = cookie_pair(&resp).expect("the login was given a cookie");

        let resp = cli.post("/step").header("cookie", &before).send().await;
        resp.assert_status_is_ok();
        // Whichever cookie the browser now holds: a local step may rotate it
        // (authorize_session does), and run_login_step must not care.
        let held = cookie_pair(&resp).unwrap_or(before);
        let session = stored_session(&storage, &held).await;
        assert_eq!(
            session.get_auth().map(|auth| auth.user_id()),
            Some(ALICE),
            "the local login did not stick"
        );
        assert_eq!(session.get_session_id(), Some(user_session));
    }

    /// While failed attempts cannot be written, a wrong password is answered
    /// alike for a name somebody has and one nobody has, and both are logged as
    /// failed sign-ins.
    #[tokio::test]
    async fn an_attempt_that_cannot_be_counted_is_logged_and_answered_alike() {
        let db = memory_db().await;
        insert_user(&db, ALICE, "alice").await;
        let services = services(db.clone()).await;
        services.config.lock().await.store.http.client_ip_header = Some("x-client-ip".into());
        db.execute_unprepared(
            "CREATE TRIGGER fail_count BEFORE INSERT ON failed_login_attempts \
             BEGIN SELECT RAISE(ABORT, 'not counted'); END",
        )
        .await
        .unwrap();
        let cli = TestClient::new(node(
            Route::new().nest(
                "/api",
                OpenApiService::new(Api, "test", "0")
                    .data(SessionStore::new())
                    .data(UnauthenticatedRequestContext::new(services).await),
            ),
            SharedSessionStorage::new(db),
        ));

        let nobody = format!("nobody-{}", Uuid::new_v4());
        let mut answers = vec![];
        for username in ["alice", nobody.as_str()] {
            let resp = cli
                .post("/api/auth/login")
                .header("host", "gate.example")
                .header("x-client-ip", "192.0.2.1")
                .body_json(&serde_json::json!({"username": username, "password": "wrong"}))
                .send()
                .await
                .0;
            let mut headers: Vec<_> = resp.headers().keys().map(ToString::to_string).collect();
            headers.sort();
            let status = resp.status();
            answers.push((
                status,
                headers,
                resp.into_body().into_string().await.unwrap(),
            ));
        }
        assert_eq!(answers[0].0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(answers[0], answers[1]);

        let failures = log_events()
            .lock()
            .unwrap()
            .iter()
            .filter(|values| {
                values.get("_type").map(String::as_str) == Some("UserAuthenticationFailed1")
                    && values.get("username") == Some(&nobody)
            })
            .count();
        assert_eq!(failures, 1);
    }
}
