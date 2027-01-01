use std::time::Duration;

use poem::http::StatusCode;
use poem::session::Session;
use poem::web::Data;
use poem::web::websocket::WebSocket;
use poem::{Endpoint, EndpointExt, FromRequest, IntoResponse, Request, Response};
use sea_orm::{DatabaseConnection, EntityTrait};
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use url::Url;
use uuid::Uuid;
use warpgate_admin::api::cluster_proxy::{ForwardedWebSocket, Owner, forward_websocket};
use warpgate_common::{
    PostQuantumService, Protocol, TargetId, TargetOptions, UserId, UserSessionId, WarpgateConfig,
    WarpgateError,
};
use warpgate_common_http::auth::{
    AuthenticatedRequestContext, FullUserAuthorization, UnauthenticatedRequestContext,
    web_reauth_required,
};
use warpgate_common_http::is_cluster_peer_request;
use warpgate_core::logging::{AuditEvent, CredentialChange, CredentialChangedVia};
use warpgate_core::target_refusals::RequestOrigin;
use warpgate_core::{ConfigProvider, Services, SessionsFilter, TargetAuthorization};
use warpgate_db_entities as entities;
use warpgate_sso::{SsoClient, SsoError, SsoProviderConfig, WarpgateIdToken};

use crate::common::{LoginProvider, SessionExt};
use crate::session::SessionStore;

pub fn emit_unknown_authentication_failed_event(
    session_id: UserSessionId,
    remote_ip: Option<std::net::IpAddr>,
    username: &str,
    credentials: &str,
    reason: &str,
) {
    AuditEvent::UserAuthenticationFailed {
        session_id,
        client_ip: remote_ip,
        username: username.to_owned(),
        credentials: credentials.to_owned(),
        reason: reason.to_owned(),
    }
    .emit();
}

pub fn audit_own_credential(
    change: CredentialChange,
    credential_type: &str,
    credential_name: Option<&str>,
    user_id: UserId,
    username: &str,
) {
    AuditEvent::CredentialChanged {
        change,
        credential_type: credential_type.to_owned(),
        credential_name: credential_name.map(str::to_owned),
        via: CredentialChangedVia::SelfService,
        user_id,
        username: username.to_owned(),
        actor_user_id: user_id,
        actor_username: Some(username.to_owned()),
    }
    .emit();
}

/// Whether the provider a login came through can end the sign-in there: as it
/// said at the login, or by a `sign_out_url` in the settings now.
pub fn provider_sign_out_supported(login: &LoginProvider, config: &WarpgateConfig) -> bool {
    login.supports_single_logout
        || provider_of(&login.name, config).is_some_and(|provider| provider.sign_out_url.is_some())
}

/// Whether signing out of Warpgate alone is off for a login
/// (`disable_local_logout`): only where the provider's sign-in can be ended
/// instead.
pub fn local_logout_disabled(login: &LoginProvider, config: &WarpgateConfig) -> bool {
    provider_sign_out_supported(login, config)
        && provider_of(&login.name, config).is_some_and(|provider| provider.disable_local_logout)
}

fn provider_of<'c>(name: &str, config: &'c WarpgateConfig) -> Option<&'c SsoProviderConfig> {
    config
        .store
        .sso_providers
        .iter()
        .find(|provider| provider.name == name)
}

/// The `scope`s the sign-out ([`crate::api::sign_out`]) takes from a session
/// whose login came through `provider`, or through none: `all` when the
/// provider's sign-in can be ended too, `gateway` unless the provider's
/// `disable_local_logout` applies. Reads the settings only.
pub fn sign_out_scopes(provider: Option<&LoginProvider>, config: &WarpgateConfig) -> &'static str {
    let configured = provider.and_then(|provider| {
        config
            .store
            .sso_providers
            .iter()
            .find(|configured| configured.name == provider.name)
            .filter(|configured| {
                provider.supports_single_logout || configured.sign_out_url.is_some()
            })
    });
    match configured {
        Some(provider) if provider.disable_local_logout => "all",
        Some(_) => "all, gateway",
        None => "gateway",
    }
}

/// Where the browser goes to end its sign-in at the SSO provider.
#[derive(Debug, PartialEq, Eq)]
pub enum ProviderSignOut {
    Address(String),
    /// The provider names no address, and neither do the settings.
    NoAddress,
    /// The provider is no longer configured.
    UnknownProvider,
}

/// Works out where a sign-in at the provider `name` is ended. An address in
/// the settings (`sign_out_url`) wins and is given exactly as written, with
/// nothing about the user or the login added. One from the provider's metadata
/// carries `return_url` and the login's ID token, as OpenID Connect
/// RP-Initiated Logout has it, so it goes nowhere but to the browser. Without
/// a `token`, when it is no longer known, the provider asks the user instead.
///
/// Asks the provider over the network when its metadata is not cached. End the
/// Warpgate login first: a provider that cannot be reached must not keep it.
pub async fn provider_sign_out(
    services: &Services,
    name: &str,
    token: Option<&WarpgateIdToken>,
    return_url: Url,
) -> Result<ProviderSignOut, WarpgateError> {
    // The configuration lock is not held across the provider's network calls.
    let provider = {
        let config = services.config.lock().await;
        let Some(provider) = provider_of(name, &config) else {
            return Ok(ProviderSignOut::UnknownProvider);
        };
        if let Some(address) = &provider.sign_out_url {
            return Ok(ProviderSignOut::Address(address.clone()));
        }
        provider.provider.clone()
    };
    let client = SsoClient::new(
        provider,
        services
            .service_crypto_level(PostQuantumService::Sso)
            .await?,
    )?;
    match client.logout(token, return_url).await {
        Ok(address) => Ok(ProviderSignOut::Address(address.into())),
        Err(SsoError::LogoutNotSupported) => Ok(ProviderSignOut::NoAddress),
        Err(error) => Err(error.into()),
    }
}

/// The sign-out address the settings give the provider `name`.
pub async fn configured_sign_out_url(services: &Services, name: &str) -> Option<String> {
    provider_of(name, &*services.config.lock().await)?
        .sign_out_url
        .clone()
}

/// Logs the browser session out: ends its login on every node
/// ([`end_login_everywhere`]), then purges it, so the session middleware
/// deletes the stored browser session and clears the cookie. Only this one
/// login ends, not the user's others.
///
/// This fails closed unless every database write fails. If ending the login
/// fails, deleting the stored browser session ends it too when that was its
/// last backing. If the deletion fails, the response is an error and the
/// browser keeps its cookie, but the login is already ended.
pub async fn logout(
    session: &Session,
    session_middleware: &Mutex<SessionStore>,
    services: &Services,
) {
    // An error is logged there.
    let _ = end_login_everywhere(session, None, session_middleware, services).await;
    session.purge();
    info!("Logout requested");
}

/// Ends the browser session's login and closes what is still open under it on
/// every node, as an administrator's close does. `keep` is the storage id of
/// the browser session when the caller goes on to write it ([`end_login`]).
/// Without one, closing the login tries once more if ending it fails; with
/// one it does not, as that would delete the stored browser session: the
/// caller passes the error on before it clears anything, and the next request
/// tries again.
///
/// The result says whether the login has ended in the database. A node that
/// cannot be reached is only logged (`Cluster::for_each_peer`), and so is a
/// connection of this node that is too busy to close: the pass over the
/// sessions ended in the database closes it later.
pub async fn end_login_everywhere(
    session: &Session,
    keep: Option<&str>,
    session_middleware: &Mutex<SessionStore>,
    services: &Services,
) -> Result<(), WarpgateError> {
    let id = session.get_session_id();
    let ended = end_login(session, keep, session_middleware, &services.db).await;
    if keep.is_some() && ended.is_err() {
        return ended;
    }
    let Some(id) = id else {
        return Ok(());
    };
    let closed = close_logins(services, vec![id])
        .await
        .inspect_err(|error| error!(%error, %id, "Could not close the user session at logout"));
    ended.or(closed)
}

/// Ends these logins in the database and closes what is open under them on
/// every node. An error means that they may not have ended. A connection of
/// this node that is too busy to close is only logged: the pass over the
/// sessions ended in the database closes it later.
pub async fn close_logins(
    services: &Services,
    ids: Vec<UserSessionId>,
) -> Result<(), WarpgateError> {
    let busy = services
        .close_sessions_not_busy(&SessionsFilter::Sessions { ids })
        .await?;
    if !busy.is_empty() {
        warn!(sessions = ?busy, "The logins have ended, but some live sessions on this node were too busy to close; closing them later");
    }
    Ok(())
}

/// Ends the browser session's login and detaches it from this node, leaving
/// the browser session's own contents to the caller.
///
/// The login is ended first, in its own transaction, which also deletes every
/// stored browser session of that login but `keep`, the storage id of the
/// caller's own browser session when the caller goes on to write it
/// ([`warpgate_core::user_sessions::revoke_keeping`]). Once it is ended, no
/// node accepts a cookie that still carries its authorization
/// (`SessionStore::handle_for_request`), and a request still in flight cannot
/// write the authorization back (`SharedSessionStorage::update_session`).
/// The store is locked only to detach the session, not while waiting for the
/// database.
///
/// The result says whether the login has ended in the database.
async fn end_login(
    session: &Session,
    keep: Option<&str>,
    session_middleware: &Mutex<SessionStore>,
    db: &DatabaseConnection,
) -> Result<(), WarpgateError> {
    let ended = match session.get_session_id() {
        Some(id) => warpgate_core::user_sessions::revoke_keeping(db, id, keep)
            .await
            .inspect_err(|error| error!(%error, %id, "Could not end the user session at logout")),
        None => Ok(()),
    };
    session_middleware.lock().await.remove_session(session);
    ended
}

/// Outcome of the checks that guard the in-browser clients. Each endpoint maps
/// it onto its own `ApiResponse` enum.
#[allow(clippy::large_enum_variant)]
pub enum WebClientTargetAccess {
    Authorized(TargetAuthorization),
    ReauthRequired,
    Forbidden,
    NotFound,
}

/// Gate for the in-browser SSH and desktop clients: a recent enough web login,
/// the global switch, and the user's authorization for the requested target.
pub async fn authorize_web_client_target(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    session: &Session,
    target_id: TargetId,
) -> poem::Result<WebClientTargetAccess> {
    // A ticket is authorized for exactly one target; it must not be able to open
    // an in-browser client to any target the *user* can reach. Requiring a
    // full-user proof keeps this endpoint off the ticket path entirely.
    let Some(full) = ctx.auth.as_full_user() else {
        return Ok(WebClientTargetAccess::Forbidden);
    };

    if web_reauth_required(ctx, session).await? {
        return Ok(WebClientTargetAccess::ReauthRequired);
    }

    if !ctx.parameters().await?.web_clients_enabled {
        return Ok(WebClientTargetAccess::Forbidden);
    }

    let config_provider = ctx.services().config_provider.as_ref();
    let Some(target) = config_provider.get_target_by_id(target_id).await? else {
        return Ok(WebClientTargetAccess::NotFound);
    };

    let Some(protocol) = web_client_protocol(&target.options) else {
        return Ok(WebClientTargetAccess::NotFound);
    };

    let identity = full.identity(protocol);

    let origin = RequestOrigin {
        session_id: session.get_session_id(),
        client_ip: ctx.trusted_client_ip(req),
    };

    Ok(ctx
        .services()
        .authorize_target(&identity, target, origin)
        .await?
        .map_or(
            WebClientTargetAccess::Forbidden,
            WebClientTargetAccess::Authorized,
        ))
}

/// only the protocols that can be proxied through a web client (SSH, RDP, VNC)
const fn web_client_protocol(options: &TargetOptions) -> Option<Protocol> {
    match options {
        TargetOptions::Ssh(_) => Some(Protocol::Ssh),
        TargetOptions::Vnc(_) => Some(Protocol::Vnc),
        TargetOptions::Rdp(_) => Some(Protocol::Rdp),
        _ => None,
    }
}

/// Resolves the model for the authenticated account. Takes a
/// [`FullUserAuthorization`] rather than a raw `RequestAuthorization` so a
/// target-scoped ticket cannot be resolved to a full account here — the callers
/// that manage credentials and tokens all route through this.
///
/// Keyed by id, not username: a username is reusable, so a session issued to a
/// since-deleted account must not resolve to a new account carrying the same name.
pub async fn get_user(
    auth: &FullUserAuthorization,
    db: &DatabaseConnection,
) -> Result<Option<entities::User::Model>, WarpgateError> {
    Ok(entities::User::Entity::find_by_id(auth.user_id())
        .one(db)
        .await?)
}

/// The browser session a request is made in: `None` for one with an API token, whatever
/// cookie it carries.
pub fn browser_session_id(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
) -> Option<UserSessionId> {
    ctx.auth
        .is_session()
        .then(|| session.get_session_id())
        .flatten()
}

/// The node holding a web-client session's live state. Web-client sessions
/// are direct-protocol user sessions, so the session id is the user-session
/// id and its row records the owning node. A missing or ended row resolves
/// `Local`, where the manager lookup then reports not-found.
///
/// `None` when the session was opened from another browser session than the one
/// `req` is made in: only that one may use it, and the answer is a 404. A
/// session opened with an API token was opened from none, and is there for every
/// sign-in and API token of its user.
pub async fn web_client_session_owner(
    ctx: &AuthenticatedRequestContext,
    req: &Request,
    session_id: UserSessionId,
) -> poem::Result<Option<Owner>> {
    let Some(row) = entities::UserSession::Entity::find_by_id(session_id)
        .one(&ctx.services().db)
        .await
        .map_err(WarpgateError::from)?
    else {
        return Ok(Some(Owner::Local));
    };
    // The node that forwarded a request has checked this, and passes on who the user
    // is, but not their browser session.
    if row.opened_from.is_some() && !is_cluster_peer_request(req) {
        let browser_session = req
            .data::<Session>()
            .and_then(|session| browser_session_id(ctx, session));
        if row.opened_from != browser_session {
            return Ok(None);
        }
    }
    if row.ended.is_some() {
        return Ok(Some(Owner::Local));
    }
    Ok(Some(ctx.services().cluster.owner(row.node_id).await?))
}

/// Wraps a web-client websocket endpoint (`:session_id` in its path) with
/// session-owner forwarding: a stream request landing on a node that does not
/// hold the session's live state is forwarded to the node that does. One from
/// another browser session than the session was opened from gets a 404.
pub fn forward_ws_to_session_owner<E: Endpoint + 'static>(
    ep: E,
) -> impl Endpoint<Output = Response> {
    ep.around(|ep, req| async move {
        let Some(ctx) = req.data::<AuthenticatedRequestContext>().cloned() else {
            return ep.call(req).await.map(IntoResponse::into_response);
        };
        let session_id = req
            .raw_path_param("session_id")
            .and_then(|raw| raw.parse::<Uuid>().ok())
            .map(UserSessionId);
        let Some(session_id) = session_id else {
            return ep.call(req).await.map(IntoResponse::into_response);
        };
        match web_client_session_owner(&ctx, &req, session_id).await? {
            None => Err(poem::Error::from_string(
                "Session not found",
                StatusCode::NOT_FOUND,
            )),
            Some(Owner::Local) => ep.call(req).await.map(IntoResponse::into_response),
            Some(Owner::Remote(remote)) => {
                let ws = WebSocket::from_request_without_body(&req).await?;
                let client = ForwardedWebSocket::Client(session_id);
                forward_websocket(&ctx, &req, ws, remote, client).await
            }
        }
    })
}

#[cfg(test)]
mod logout_tests {
    //! Logging out ends the login everywhere: at once, against a request
    //! still in flight, when the database is briefly busy, when the IdP's
    //! single logout cannot run, and at the SSO step-up's forced logout.
    use std::str::FromStr;
    use std::sync::Arc;

    use poem::session::{ServerSession, SessionStorage};
    use poem::test::{TestClient, TestResponse};
    use poem::{Route, get, handler};
    use poem_openapi::OpenApiService;
    use sea_orm::ActiveValue::Set;
    use time::OffsetDateTime;
    use warpgate_common::StepUpIntervalConfig;
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
    use warpgate_db_entities::{HttpSession, UserSession};
    use warpgate_sso::WarpgateIdToken;

    use super::*;
    use crate::common::{SESSION_COOKIE_NAME, SsoLoginState, session_cookie_config};
    use crate::session_storage::SharedSessionStorage;
    use crate::test_db::{file_db, hold_write_lock, memory_db, services};

    const ALICE: UserId = UserId(Uuid::from_u128(1));
    const LOGOUT: &str = "/api/auth/logout";

    /// Logs the browser session in as alice, the way a completed login
    /// leaves it: a user session attributed to her, and her authorization.
    #[handler]
    async fn log_in(
        req: &Request,
        session: &Session,
        store: Data<&Arc<Mutex<SessionStore>>>,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        let handle = store.lock().await.handle_for_request(req, ctx.0).await?;
        handle
            .lock()
            .await
            .set_user_info(AuthStateUserInfo {
                id: ALICE,
                username: "alice".into(),
            })
            .await?;
        session.set_auth(SessionAuthorization::User {
            user_id: ALICE,
            username: "alice".into(),
        });
        let id = handle.lock().await.user_session_id();
        Ok(id.0.to_string())
    }

    /// Who the cookie is logged in as.
    #[handler]
    fn whoami(session: &Session) -> String {
        session
            .get_auth()
            .map_or_else(|| "nobody".into(), |auth| auth.username().to_owned())
    }

    /// Marks the browser session as an SSO login through `provider`, with an
    /// unsigned ID token: nothing on the logout path verifies it.
    #[handler]
    fn seed_sso_login(session: &Session) {
        let segment = |json: &str| data_encoding::BASE64URL_NOPAD.encode(json.as_bytes());
        let token = format!(
            "{}.{}.{}",
            segment(r#"{"alg":"RS256"}"#),
            segment(
                r#"{"iss":"https://idp.invalid","aud":["warpgate"],"exp":4102444800,"iat":1700000000,"sub":"alice"}"#
            ),
            segment("signature"),
        );
        session.set_sso_login_state(SsoLoginState {
            token: WarpgateIdToken::from_str(&token).unwrap(),
            provider: "removed".into(),
            supports_single_logout: true,
            // As the SSO return sets them: the token's `sub`, and no `sid`
            // claim in this token.
            subject: Some("alice".into()),
            sid: None,
        });
    }

    const AFTER_GATE: &str = "written_after_the_gate";

    /// A route behind the real step-up check (`end_session_if_step_up_stale`). When the gate
    /// logs the session out, the request goes on, as `page_auth` does into
    /// the login flow, and writes to the session.
    #[handler]
    fn gated() -> &'static str {
        "past the gate"
    }

    async fn step_up_gate<E: Endpoint + 'static>(ep: Arc<E>, req: Request) -> poem::Result<String> {
        let session = <&Session>::from_request_without_body(&req).await?.clone();
        let auth = session
            .get_auth()
            .ok_or_else(|| poem::Error::from_status(poem::http::StatusCode::UNAUTHORIZED))?;
        let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
            .await?
            .to_authenticated(RequestAuthorization::Session(auth));
        if crate::common::end_session_if_step_up_stale(&req, &ctx).await? {
            session.set(AFTER_GATE, true);
            return Ok("stepped up".into());
        }
        ep.call(req).await?;
        Ok("past the gate".into())
    }

    /// The same gate as an API route has it (`endpoint_auth`): a session it
    /// logs out is answered with an error, on which the session middleware
    /// writes nothing back.
    async fn step_up_gate_api<E: Endpoint + 'static>(
        ep: Arc<E>,
        req: Request,
    ) -> poem::Result<String> {
        let answer = step_up_gate(ep, req).await?;
        if answer == "stepped up" {
            return Err(poem::Error::from_status(
                poem::http::StatusCode::UNAUTHORIZED,
            ));
        }
        Ok(answer)
    }

    /// The real logout endpoints behind the session middleware production
    /// uses.
    async fn app(db: DatabaseConnection, storage: SharedSessionStorage) -> impl Endpoint {
        app_with(services(db).await, storage).await
    }

    async fn app_with(services: Services, storage: SharedSessionStorage) -> impl Endpoint {
        crate::test_db::insert_user(&services.db, ALICE, "alice").await;
        let ctx = UnauthenticatedRequestContext::new(services).await;
        Route::new()
            .at("/login", get(log_in))
            .at("/whoami", get(whoami))
            .at("/seed/sso-login", get(seed_sso_login))
            .at("/gated", get(gated).around(step_up_gate))
            .at("/gated-api", get(gated).around(step_up_gate_api))
            .nest(
                "/api",
                OpenApiService::new(
                    (crate::api::auth::Api, crate::api::sso_provider_list::Api),
                    "test",
                    "1.0",
                ),
            )
            .data(SessionStore::new())
            .data(ctx)
            .with(ServerSession::new(session_cookie_config(), storage))
    }

    struct Login {
        cookie: String,
        storage_id: String,
        id: UserSessionId,
    }

    async fn log_in_as_alice(cli: &TestClient<impl Endpoint>) -> Login {
        let resp = cli.get("/login").send().await;
        resp.assert_status_is_ok();
        let cookie = session_cookie(&resp).expect("the login sets a cookie");
        let id = UserSessionId(
            resp.0
                .into_body()
                .into_string()
                .await
                .unwrap()
                .parse()
                .unwrap(),
        );
        let (_, storage_id) = cookie.split_once('=').unwrap();
        Login {
            storage_id: storage_id.to_owned(),
            cookie,
            id,
        }
    }

    /// The `name=value` pair of the session cookie the response sets, if any.
    fn session_cookie(resp: &TestResponse) -> Option<String> {
        resp.0
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .find(|pair| pair.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
            .map(ToOwned::to_owned)
    }

    fn clears_session_cookie(resp: &TestResponse) -> bool {
        resp.0
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| {
                value.starts_with(&format!("{SESSION_COOKIE_NAME}="))
                    && value.to_ascii_lowercase().contains("max-age=0")
            })
    }

    async fn is_ended(db: &DatabaseConnection, id: UserSessionId) -> bool {
        UserSession::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ended
            .is_some()
    }

    async fn is_stored(db: &DatabaseConnection, storage_id: &str) -> bool {
        HttpSession::Entity::find_by_id(storage_id.to_owned())
            .one(db)
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn logout_ends_the_login_and_clears_the_cookie() {
        let db = memory_db().await;
        let cli = TestClient::new(app(db.clone(), SharedSessionStorage::new(db.clone())).await);
        let login = log_in_as_alice(&cli).await;

        let resp = cli
            .post(LOGOUT)
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_status(poem::http::StatusCode::CREATED);

        assert!(is_ended(&db, login.id).await, "the login was not ended");
        assert!(
            !is_stored(&db, &login.storage_id).await,
            "the stored browser session survived the logout"
        );
        assert!(
            clears_session_cookie(&resp),
            "the logout did not clear the cookie"
        );
    }

    /// A request that loaded the browser session before the logout and writes
    /// it back after (any request does, once a minute, to keep the session
    /// alive) must not restore the login.
    #[tokio::test]
    async fn an_in_flight_write_back_cannot_undo_a_logout() {
        let db = memory_db().await;
        let storage = SharedSessionStorage::new(db.clone());
        let cli = TestClient::new(app(db.clone(), storage.clone()).await);
        let login = log_in_as_alice(&cli).await;
        let in_flight = storage
            .load_session(&login.storage_id)
            .await
            .unwrap()
            .unwrap();

        let resp = cli
            .post(LOGOUT)
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_status(poem::http::StatusCode::CREATED);
        storage
            .update_session(
                &login.storage_id,
                &in_flight,
                Some(Duration::from_secs(3600)),
            )
            .await
            .unwrap();

        let resp = cli
            .get("/whoami")
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_status_is_ok();
        resp.assert_text("nobody").await;
        assert!(is_ended(&db, login.id).await, "the login was not ended");
    }

    /// The database stays locked past the first write's busy timeout but
    /// not the second's: the login must still end.
    #[tokio::test]
    async fn logout_ends_the_login_when_the_database_is_briefly_busy() {
        let (db, _temp) = file_db(Duration::from_millis(400)).await;
        let cli = TestClient::new(app(db.clone(), SharedSessionStorage::new(db.clone())).await);
        let login = log_in_as_alice(&cli).await;

        let writer = hold_write_lock(&db, Duration::from_millis(600)).await;
        let resp = cli
            .post(LOGOUT)
            .header("cookie", &login.cookie)
            .send()
            .await;
        writer.await.unwrap();

        assert!(is_ended(&db, login.id).await, "the login was not ended");
        assert!(
            !is_stored(&db, &login.storage_id).await,
            "the stored browser session survived the logout"
        );
        resp.assert_status(poem::http::StatusCode::CREATED);
    }

    /// A logout that could not write anything must not report success. The
    /// login itself survives here, which is accepted: without a database
    /// write nothing can end it cluster-wide, and clearing the browser's
    /// cookie alone is a separate decision.
    #[tokio::test]
    async fn logout_that_cannot_write_is_not_reported_as_success() {
        let (db, _temp) = file_db(Duration::from_millis(200)).await;
        let cli = TestClient::new(app(db.clone(), SharedSessionStorage::new(db.clone())).await);
        let login = log_in_as_alice(&cli).await;

        let writer = hold_write_lock(&db, Duration::from_millis(1500)).await;
        let resp = cli
            .post(LOGOUT)
            .header("cookie", &login.cookie)
            .send()
            .await;
        writer.await.unwrap();

        assert!(!resp.0.status().is_success(), "status {}", resp.0.status());
    }

    /// The login must not depend on its last stored browser session for
    /// ending: with a second one naming it, removing the logged-out one does
    /// not end it, so only the logout's own step can.
    #[tokio::test]
    async fn logout_ends_a_login_that_has_another_browser_session() {
        let db = memory_db().await;
        let cli = TestClient::new(app(db.clone(), SharedSessionStorage::new(db.clone())).await);
        let login = log_in_as_alice(&cli).await;
        HttpSession::Entity::insert(HttpSession::ActiveModel {
            id: Set("another-browser".into()),
            expires: Set(None),
            data: Set("{}".into()),
            updated: Set(OffsetDateTime::now_utc()),
            user_session_id: Set(Some(login.id)),
            ..Default::default()
        })
        .exec(&db)
        .await
        .unwrap();

        let resp = cli
            .post(LOGOUT)
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_status(poem::http::StatusCode::CREATED);

        assert!(is_ended(&db, login.id).await, "the login was not ended");
    }

    /// The SSO logout ends the Warpgate login even when the IdP's single
    /// logout cannot run, here because the provider is no longer configured.
    #[tokio::test]
    async fn sso_logout_ends_the_login_when_the_provider_is_gone() {
        let db = memory_db().await;
        let cli = TestClient::new(app(db.clone(), SharedSessionStorage::new(db.clone())).await);
        let login = log_in_as_alice(&cli).await;
        cli.get("/seed/sso-login")
            .header("cookie", &login.cookie)
            .send()
            .await
            .assert_status_is_ok();

        cli.post("/api/sso/logout")
            .header("cookie", &login.cookie)
            .header("host", "localhost")
            .send()
            .await;

        assert!(is_ended(&db, login.id).await, "the login was not ended");
    }

    /// The step-up's forced logout ends the login, and keeps the browser
    /// session writable for the login flow the request goes on to.
    #[tokio::test]
    async fn step_up_ends_the_login_and_keeps_later_session_writes() {
        let db = memory_db().await;
        let storage = SharedSessionStorage::new(db.clone());
        let services = services(db.clone()).await;
        services.config.lock().await.store.step_up_interval = Some(StepUpIntervalConfig {
            http: Some(Duration::from_secs(3600)),
            ..Default::default()
        });
        let cli = TestClient::new(app_with(services, storage.clone()).await);
        let login = log_in_as_alice(&cli).await;

        let resp = cli
            .get("/gated")
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_status_is_ok();
        resp.assert_text("stepped up").await;

        assert!(is_ended(&db, login.id).await, "the login was not ended");
        let stored = storage.load_session(&login.storage_id).await.unwrap();
        assert!(
            stored.is_some_and(|entries| entries.contains_key(AFTER_GATE)),
            "the write after the gate was lost"
        );
    }

    /// The forced logout holds when the request it happens on is answered
    /// with an error, as an API request is: the same cookie is signed in as
    /// nobody afterwards, and the browser can sign in again with it.
    #[tokio::test]
    async fn step_up_on_an_api_request_signs_the_browser_out() {
        let db = memory_db().await;
        let storage = SharedSessionStorage::new(db.clone());
        let services = services(db.clone()).await;
        services.config.lock().await.store.step_up_interval = Some(StepUpIntervalConfig {
            http: Some(Duration::from_secs(3600)),
            ..Default::default()
        });
        let cli = TestClient::new(app_with(services, storage.clone()).await);
        let login = log_in_as_alice(&cli).await;

        let resp = cli
            .get("/gated-api")
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_status(poem::http::StatusCode::UNAUTHORIZED);

        assert!(is_ended(&db, login.id).await, "the login was not ended");
        let resp = cli
            .get("/whoami")
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_text("nobody").await;

        let resp = cli
            .get("/login")
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_status_is_ok();
        let resp = cli
            .get("/whoami")
            .header("cookie", &login.cookie)
            .send()
            .await;
        resp.assert_text("alice").await;
    }
}

#[cfg(test)]
mod web_client_target_tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, EntityTrait};
    use time::OffsetDateTime;
    use warpgate_common::RoleId;
    use warpgate_common_http::auth::UnauthenticatedRequestContext;
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
    use warpgate_db_entities::{Role, Target, TargetRoleAssignment, UserRoleAssignment};

    use super::*;
    use crate::session::SESSION_ID_SESSION_KEY;
    use crate::test_db::{insert_bound_target, insert_user, memory_db, services, target_refusals};

    /// The in-browser clients write the audit entry of a refused target, and
    /// none for an allowed one or an id that is no target.
    #[tokio::test]
    async fn a_refused_target_is_audited() {
        let db = memory_db().await;
        let user_id = UserId(Uuid::new_v4());
        insert_user(&db, user_id, "alice").await;
        let target_id = insert_bound_target(&db, "vm1.warp.example").await;
        Target::ActiveModel {
            id: Set(target_id),
            kind: Set(Target::TargetKind::Ssh),
            options: Set(serde_json::json!({"ssh": {
                "host": "h",
                "port": 22,
                "username": "u",
                "auth": {"kind": "publickey"},
            }})),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();
        let ctx = UnauthenticatedRequestContext::new(services(db.clone()).await)
            .await
            .to_authenticated(RequestAuthorization::Session(SessionAuthorization::User {
                user_id,
                username: "alice".into(),
            }));
        let session_id = UserSessionId(Uuid::new_v4());
        let session = Session::default();
        session.set(SESSION_ID_SESSION_KEY, session_id);
        let req = Request::builder().finish();
        let ask = async |target_id| {
            authorize_web_client_target(&req, &ctx, &session, target_id)
                .await
                .unwrap()
        };

        let unknown = TargetId(Uuid::new_v4());
        assert!(matches!(
            ask(unknown).await,
            WebClientTargetAccess::NotFound
        ));
        assert!(target_refusals(unknown).is_empty());

        for _ in 0..2 {
            assert!(matches!(
                ask(target_id).await,
                WebClientTargetAccess::Forbidden
            ));
        }
        let refused = target_refusals(target_id);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].get("session_id"), Some(&session_id.to_string()));
        assert_eq!(refused[0].get("protocol").map(String::as_str), Some("SSH"));

        let role_id = RoleId(Uuid::new_v4());
        Role::Entity::insert(Role::ActiveModel {
            id: Set(role_id),
            name: Set("role".into()),
            description: Set(String::new()),
            is_default: Set(false),
            ..Default::default()
        })
        .exec(&db)
        .await
        .unwrap();
        TargetRoleAssignment::Entity::insert(TargetRoleAssignment::ActiveModel {
            target_id: Set(target_id),
            role_id: Set(role_id),
        })
        .exec(&db)
        .await
        .unwrap();
        UserRoleAssignment::Entity::insert(UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            granted_at: Set(Some(OffsetDateTime::now_utc())),
            expires_at: Set(None),
            revoked_at: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        session.set(SESSION_ID_SESSION_KEY, UserSessionId(Uuid::new_v4()));
        assert!(matches!(
            ask(target_id).await,
            WebClientTargetAccess::Authorized(_)
        ));
        assert_eq!(target_refusals(target_id).len(), 1);
    }
}
