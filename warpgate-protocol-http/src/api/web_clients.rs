//! Common API and logic for SSH/RDP web clients

use std::future::Future;
use std::ops::Deref;

use poem::http::StatusCode;
use poem::session::Session;
use poem::{Request, Response};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object};
use warpgate_admin::api::cluster_proxy::{
    ReparseForwardedResponse, forwarded_error, parse_forwarded_body, proxy_or_serve,
};
use warpgate_common::{TargetId, UserSessionId, WarpgateError};
use warpgate_core::TargetAuthorization;
use warpgate_db_entities::Target::TargetKind;
use warpgate_web_clients_common::{
    ClientManager, ManagedSession, SessionPhase, Sheddable, WebSession,
};

use crate::api::auth_scheme::AuthedSession;
use crate::api::common::{
    WebClientTargetAccess, authorize_web_client_target, browser_session_id,
    web_client_session_owner,
};

#[derive(Object)]
pub struct WebClientSessionCreated {
    pub session_id: UserSessionId,
}

#[derive(Object)]
pub struct WebClientSessionInfo {
    pub target_name: String,
    pub target_kind: TargetKind,
}

#[derive(ApiResponse)]
pub enum CreateWebClientSessionResponse {
    #[oai(status = 201)]
    Created(Json<WebClientSessionCreated>),
    #[oai(status = 401)]
    ReauthRequired,
    #[oai(status = 403)]
    Forbidden,
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 429)]
    TooManyRequests,
}

#[derive(ApiResponse)]
pub enum GetWebClientSessionResponse {
    #[oai(status = 200)]
    Ok(Json<WebClientSessionInfo>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
pub enum DeleteWebClientSessionResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

/// `start` registers the session and returns its id. It is given the browser session
/// that the new one is opened from and ends with: `None` for an API token, which has none.
///
/// A browser session that has ended, and a user who may no longer sign in (deleted or
/// renamed, or at an address they are not allowed), get the answer of a sign-in that is
/// too old. The page then asks for a new one, which says what is wrong if it is refused.
pub async fn create_web_client_session<F, Fut>(
    req: &Request,
    ctx: &AuthedSession,
    session: &Session,
    target_id: TargetId,
    start: F,
) -> poem::Result<CreateWebClientSessionResponse>
where
    F: FnOnce(Option<UserSessionId>, TargetAuthorization) -> Fut,
    Fut: Future<Output = Result<UserSessionId, WarpgateError>>,
{
    let authorization = match authorize_web_client_target(req, ctx, session, target_id).await? {
        WebClientTargetAccess::Authorized(authorization) => authorization,
        WebClientTargetAccess::ReauthRequired => {
            return Ok(CreateWebClientSessionResponse::ReauthRequired);
        }
        WebClientTargetAccess::Forbidden => return Ok(CreateWebClientSessionResponse::Forbidden),
        WebClientTargetAccess::NotFound => return Ok(CreateWebClientSessionResponse::NotFound),
    };

    let opened_from = browser_session_id(ctx, session);
    if ctx.auth.is_session() && opened_from.is_none() {
        return Ok(CreateWebClientSessionResponse::ReauthRequired);
    }

    Ok(match start(opened_from, authorization).await {
        Ok(session_id) => {
            CreateWebClientSessionResponse::Created(Json(WebClientSessionCreated { session_id }))
        }
        Err(WarpgateError::SessionLimitReached) => CreateWebClientSessionResponse::TooManyRequests,
        Err(WarpgateError::UserSessionEnded | WarpgateError::UserNoLongerAdmitted) => {
            CreateWebClientSessionResponse::ReauthRequired
        }
        Err(WarpgateError::InvalidTarget) => CreateWebClientSessionResponse::NotFound,
        Err(e) => return Err(e.into()),
    })
}

pub async fn get_web_client_session<S, M>(
    ctx: &AuthedSession,
    req: &Request,
    session_id: UserSessionId,
    manager: &ClientManager<S>,
) -> poem::Result<GetWebClientSessionResponse>
where
    S: ManagedSession + Deref<Target = WebSession<M>>,
    M: Sheddable + From<SessionPhase>,
{
    let Some(owner) = web_client_session_owner(ctx, req, session_id).await? else {
        return Ok(GetWebClientSessionResponse::NotFound);
    };
    proxy_or_serve(ctx, req, owner, None::<&()>, || async {
        let Some(user) = ctx.auth.as_full_user() else {
            return Ok(GetWebClientSessionResponse::NotFound);
        };
        match manager.lookup_user_session(session_id, &user).await {
            Some(session) => Ok(GetWebClientSessionResponse::Ok(Json(
                WebClientSessionInfo {
                    target_name: session.target_name().into(),
                    target_kind: *session.target_kind(),
                },
            ))),
            None => Ok(GetWebClientSessionResponse::NotFound),
        }
    })
    .await
}

pub async fn delete_web_client_session<S: ManagedSession>(
    ctx: &AuthedSession,
    req: &Request,
    session_id: UserSessionId,
    manager: &ClientManager<S>,
) -> poem::Result<DeleteWebClientSessionResponse> {
    let Some(owner) = web_client_session_owner(ctx, req, session_id).await? else {
        return Ok(DeleteWebClientSessionResponse::NotFound);
    };
    proxy_or_serve(ctx, req, owner, None::<&()>, || async {
        let Some(user) = ctx.auth.as_full_user() else {
            return Ok(DeleteWebClientSessionResponse::NotFound);
        };
        if manager
            .lookup_user_session(session_id, &user)
            .await
            .is_none()
        {
            return Ok(DeleteWebClientSessionResponse::NotFound);
        }
        manager.remove_session(session_id).await;
        Ok(DeleteWebClientSessionResponse::Deleted)
    })
    .await
}

impl ReparseForwardedResponse for GetWebClientSessionResponse {
    async fn reparse_forwarded_response(response: Response) -> poem::Result<Self> {
        match response.status() {
            StatusCode::OK => Ok(Self::Ok(Json(parse_forwarded_body(response).await?))),
            StatusCode::NOT_FOUND => Ok(Self::NotFound),
            _ => Err(forwarded_error(response).await),
        }
    }
}

impl ReparseForwardedResponse for DeleteWebClientSessionResponse {
    async fn reparse_forwarded_response(response: Response) -> poem::Result<Self> {
        match response.status() {
            StatusCode::NO_CONTENT => Ok(Self::Deleted),
            StatusCode::NOT_FOUND => Ok(Self::NotFound),
            _ => Err(forwarded_error(response).await),
        }
    }
}

/// Through the API endpoints. The targets ask for an approval that nobody gives, so
/// nothing is ever dialled.
#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use futures::StreamExt;
    use poem::http::Method;
    use poem::middleware::AddData;
    use poem::session::ServerSession;
    use poem::test::{TestClient, TestResponse};
    use poem::{Endpoint, EndpointExt, IntoEndpoint, IntoResponse, Route};
    use poem_openapi::OpenApiService;
    use sea_orm::ActiveValue::Set;
    use sea_orm::{
        ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait,
        IntoActiveModel, QueryFilter,
    };
    use time::OffsetDateTime;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite;
    use uuid::Uuid;
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_common::{RoleId, TargetSessionId, UserId};
    use warpgate_common_http::auth::{
        AuthenticatedRequestContext, FullUserAuthorization, UnauthenticatedRequestContext,
    };
    use warpgate_common_http::{
        ClusterPeer, LoginWatch, RequestAuthorization, SessionAuthorization, SessionKeepalive,
    };
    use warpgate_core::cluster::REAP_INTERVAL;
    use warpgate_core::recordings::test_support::log_events;
    use warpgate_core::recordings::{RecordingOwner, TerminalRecorder};
    use warpgate_core::test_clock::run_on_paused_clock;
    use warpgate_core::user_sessions::{is_closed, revoke};
    use warpgate_core::{Services, SessionsFilter, State};
    use warpgate_db_entities::Parameters::{RecordingsDiskConfig, RecordingsStorageConfig};
    use warpgate_db_entities::SessionApprovalRequest::ApprovalRequestStatus;
    use warpgate_db_entities::{
        AdminRole, HttpSession, Node, Parameters, Recording, Role, SessionApprovalRequest, Target,
        TargetRoleAssignment, TargetSession, User, UserAdminRoleAssignment, UserRoleAssignment,
        UserSession,
    };
    use warpgate_web_desktop::WebDesktopClientManager;
    use warpgate_web_ssh::WebSshClientManager;
    use warpgate_web_ssh::session::PendingHostKey;

    use super::*;
    use crate::api::common::{close_logins, forward_ws_to_session_owner};
    use crate::common::{SessionExt, session_cookie_config};
    use crate::session::{SESSION_ID_SESSION_KEY, SessionStore, UserBoundHandle};
    use crate::session_storage::SharedSessionStorage;
    use crate::test_db::{
        insert_bound_target, insert_open_user_session, insert_user, memory_db, services,
        user_session_open,
    };

    const LOGIN_ENDED: &str = r#""phase":"closed","reason":"login_ended""#;

    struct Rig {
        services: Services,
        user_id: UserId,
        browser_session: UserSessionId,
        ssh_target: TargetId,
        vnc_target: TargetId,
        ssh: Arc<WebSshClientManager>,
        desktop: Arc<WebDesktopClientManager>,
    }

    async fn approved_target(
        db: &DatabaseConnection,
        role_id: RoleId,
        kind: TargetKind,
        options: serde_json::Value,
    ) -> TargetId {
        let target_id = insert_bound_target(db, "vm1.warp.example").await;
        Target::ActiveModel {
            id: Set(target_id),
            kind: Set(kind),
            options: Set(options),
            require_approval: Set(true),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        TargetRoleAssignment::Entity::insert(TargetRoleAssignment::ActiveModel {
            target_id: Set(target_id),
            role_id: Set(role_id),
        })
        .exec(db)
        .await
        .unwrap();
        target_id
    }

    async fn rig() -> Rig {
        let db = memory_db().await;
        let user_id = UserId(Uuid::new_v4());
        insert_user(&db, user_id, "alice").await;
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
        let ssh = serde_json::json!({"ssh": {
            "host": "h",
            "port": 22,
            "username": "u",
            "auth": {"kind": "publickey"},
        }});
        let vnc = serde_json::json!({"vnc": {"host": "h", "port": 5900}});
        Rig {
            user_id,
            browser_session: insert_open_user_session(&db, user_id).await,
            ssh_target: approved_target(&db, role_id, TargetKind::Ssh, ssh).await,
            vnc_target: approved_target(&db, role_id, TargetKind::Vnc, vnc).await,
            services: services(db).await,
            ssh: Arc::default(),
            desktop: Arc::default(),
        }
    }

    impl Rig {
        fn cookie(&self) -> RequestAuthorization {
            RequestAuthorization::Session(SessionAuthorization::User {
                user_id: self.user_id,
                username: "alice".into(),
            })
        }

        fn token(&self) -> RequestAuthorization {
            RequestAuthorization::UserToken {
                user_id: self.user_id,
                username: "alice".into(),
            }
        }

        async fn context(&self, auth: RequestAuthorization) -> AuthenticatedRequestContext {
            UnauthenticatedRequestContext::new(self.services.clone())
                .await
                .to_authenticated(auth)
        }

        fn app(
            &self,
            ctx: AuthenticatedRequestContext,
            session: Session,
        ) -> impl Endpoint<Output = Response> {
            OpenApiService::new(
                (crate::api::web_ssh::Api, crate::api::web_desktop::Api),
                "test",
                "1.0",
            )
            .into_endpoint()
            .with(AddData::new(ctx))
            .with(AddData::new(session))
            .with(AddData::new(self.ssh.clone()))
            .with(AddData::new(self.desktop.clone()))
        }

        /// The WebSockets of the clients, routed as in `lib.rs`.
        fn streams(
            &self,
            ctx: AuthenticatedRequestContext,
            session: Session,
        ) -> impl Endpoint<Output = Response> + 'static {
            Route::new()
                .at(
                    "/web-ssh/sessions/:session_id/stream",
                    forward_ws_to_session_owner(warpgate_web_ssh::api::ws_handler),
                )
                .at(
                    "/web-desktop/sessions/:session_id/stream",
                    forward_ws_to_session_owner(warpgate_web_desktop::api::ws_handler),
                )
                .with(AddData::new(ctx))
                .with(AddData::new(session))
                .with(AddData::new(self.ssh.clone()))
                .with(AddData::new(self.desktop.clone()))
        }

        async fn create(
            &self,
            client: &str,
            auth: RequestAuthorization,
            browser_session: Option<UserSessionId>,
        ) -> TestResponse {
            let session = Session::default();
            if let Some(id) = browser_session {
                session.set(SESSION_ID_SESSION_KEY, id);
            }
            let (header, value) = if auth.is_session() {
                ("cookie", "warpgate-http-session=x")
            } else {
                ("x-warpgate-token", "x")
            };
            let target_id = match client {
                "web-ssh" => self.ssh_target,
                _ => self.vnc_target,
            };
            TestClient::new(self.app(self.context(auth).await, session))
                .post(format!("/{client}/sessions"))
                .header(header, value)
                .body_json(&serde_json::json!({"target_id": target_id}))
                .send()
                .await
        }

        /// A session that waits for its approval.
        async fn waiting(&self, client: &str, auth: RequestAuthorization) -> UserSessionId {
            let resp = self.create(client, auth, Some(self.browser_session)).await;
            resp.assert_status(StatusCode::CREATED);
            let body = resp.json().await;
            let id = body.value().object().get("session_id").string().to_owned();
            let id = UserSessionId(id.parse().unwrap());
            until(async || self.approval(id).await == Some(ApprovalRequestStatus::Pending)).await;
            id
        }

        async fn approval(&self, id: UserSessionId) -> Option<ApprovalRequestStatus> {
            SessionApprovalRequest::Entity::find()
                .all(&self.services.db)
                .await
                .unwrap()
                .into_iter()
                .find(|request| request.session_id == id)
                .map(|request| request.status)
        }

        async fn opened_from(&self, id: UserSessionId) -> Option<UserSessionId> {
            UserSession::Entity::find_by_id(id)
                .one(&self.services.db)
                .await
                .unwrap()
                .unwrap()
                .opened_from
        }

        async fn user(&self) -> FullUserAuthorization {
            self.context(self.cookie())
                .await
                .auth
                .as_full_user()
                .unwrap()
        }

        /// How many web clients are open, by the database.
        async fn open_clients(&self) -> usize {
            UserSession::Entity::find()
                .all(&self.services.db)
                .await
                .unwrap()
                .into_iter()
                .filter(|row| row.id != self.browser_session && row.ended.is_none())
                .count()
        }
    }

    async fn until(condition: impl AsyncFn() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !condition().await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("in time");
    }

    /// Signing out ends what was opened in that browser session, also while it waits
    /// for an approval and with no page attached.
    async fn ends_with_the_sign_in<S, M>(rig: &Rig, client: &str, manager: &ClientManager<S>)
    where
        S: ManagedSession + Deref<Target = WebSession<M>>,
        M: Sheddable + From<SessionPhase> + serde::Serialize,
    {
        let id = rig.waiting(client, rig.cookie()).await;
        assert_eq!(rig.opened_from(id).await, Some(rig.browser_session));
        let user = rig.user().await;
        let session = manager.lookup_user_session(id, &user).await.unwrap();

        close_logins(&rig.services, vec![rig.browser_session])
            .await
            .unwrap();

        until(async || manager.lookup_user_session(id, &user).await.is_none()).await;
        assert!(!user_session_open(&rig.services.db, id).await);
        assert_eq!(
            rig.approval(id).await,
            Some(ApprovalRequestStatus::Abandoned)
        );
        let messages = session.drain_buffer().await;
        let last = serde_json::to_string(messages.last().unwrap()).unwrap();
        assert!(last.contains(LOGIN_ENDED), "{last}");
    }

    #[tokio::test]
    async fn a_terminal_ends_with_the_sign_in_it_was_opened_from() {
        let rig = rig().await;
        ends_with_the_sign_in(&rig, "web-ssh", &rig.ssh).await;
    }

    #[tokio::test]
    async fn a_desktop_ends_with_the_sign_in_it_was_opened_from() {
        let rig = rig().await;
        ends_with_the_sign_in(&rig, "web-desktop", &rig.desktop).await;
    }

    /// A client that waits for its approval reads in the database that it is closed, and may
    /// do so before this node is told of the close, which here it never is. Its page still
    /// learns whether that is because of the sign-in.
    #[tokio::test]
    async fn a_waiting_terminal_finds_out_by_itself_that_its_sign_in_has_ended() {
        for (sign_in, approved, told) in [
            (false, false, r#""reason":"approval_timed_out""#),
            (true, false, LOGIN_ENDED),
            (true, true, LOGIN_ENDED),
        ] {
            let rig = rig().await;
            let db = &rig.services.db;
            let user = rig.user().await;
            let id = rig.waiting("web-ssh", rig.cookie()).await;
            let terminal = rig.ssh.lookup_user_session(id, &user).await.unwrap();
            if approved {
                SessionApprovalRequest::Entity::update_many()
                    .set(SessionApprovalRequest::ActiveModel {
                        status: Set(ApprovalRequestStatus::Approved),
                        ..Default::default()
                    })
                    .filter(SessionApprovalRequest::Column::SessionId.eq(id))
                    .exec(db)
                    .await
                    .unwrap();
            }
            let ended = if sign_in { rig.browser_session } else { id };
            revoke(db, ended).await.unwrap();
            until(async || rig.ssh.lookup_user_session(id, &user).await.is_none()).await;
            let messages = terminal.drain_buffer().await;
            let last = serde_json::to_string(messages.last().unwrap()).unwrap();
            assert!(last.contains(told), "{sign_in} {approved}: {last}");
        }
    }

    /// One opened with an API token belongs to no browser session, whatever cookie the
    /// request carries.
    #[tokio::test]
    async fn a_client_opened_with_an_api_token_outlives_a_sign_out() {
        let rig = rig().await;
        let terminal = rig.waiting("web-ssh", rig.token()).await;
        let desktop = rig.waiting("web-desktop", rig.token()).await;
        assert_eq!(rig.opened_from(terminal).await, None);
        assert_eq!(rig.opened_from(desktop).await, None);

        close_logins(&rig.services, vec![rig.browser_session])
            .await
            .unwrap();

        let user = rig.user().await;
        let terminal = rig.ssh.lookup_user_session(terminal, &user).await.unwrap();
        let desktop = rig
            .desktop
            .lookup_user_session(desktop, &user)
            .await
            .unwrap();
        assert!(!terminal.cancellation().is_cancelled());
        assert!(!desktop.cancellation().is_cancelled());
        assert_eq!(rig.open_clients().await, 2);
    }

    /// The page asks for a new sign-in when the browser session has just ended.
    #[tokio::test]
    async fn nothing_is_opened_from_a_browser_session_that_has_ended() {
        let rig = rig().await;
        close_logins(&rig.services, vec![rig.browser_session])
            .await
            .unwrap();
        for client in ["web-ssh", "web-desktop"] {
            rig.create(client, rig.cookie(), Some(rig.browser_session))
                .await
                .assert_status(StatusCode::UNAUTHORIZED);
        }
        until(async || rig.open_clients().await == 0).await;
    }

    /// Also when the user no longer has the name of the sign-in.
    #[tokio::test]
    async fn a_user_who_is_no_longer_admitted_is_asked_to_sign_in() {
        let rig = rig().await;
        User::ActiveModel {
            id: Set(rig.user_id),
            username: Set("alice2".into()),
            ..Default::default()
        }
        .update(&rig.services.db)
        .await
        .unwrap();
        for client in ["web-ssh", "web-desktop"] {
            let resp = rig
                .create(client, rig.cookie(), Some(rig.browser_session))
                .await;
            resp.assert_status(StatusCode::UNAUTHORIZED);
            // As for a sign-in that is too old.
            resp.assert_text("").await;
        }
        until(async || rig.open_clients().await == 0).await;
    }

    /// And when the cookie names no browser session the client could end with.
    #[tokio::test]
    async fn a_cookie_without_a_browser_session_is_asked_to_sign_in() {
        let rig = rig().await;
        for client in ["web-ssh", "web-desktop"] {
            rig.create(client, rig.cookie(), None)
                .await
                .assert_status(StatusCode::UNAUTHORIZED);
        }
        until(async || rig.open_clients().await == 0).await;
    }

    /// The upgrade to a WebSocket is accepted, but the connection never becomes one. The
    /// client is ended when its time is up, like one that no page has come for.
    async fn ends_after_a_failed_upgrade<S: ManagedSession>(
        rig: &Rig,
        client: &str,
        manager: &ClientManager<S>,
    ) {
        let id = rig.waiting(client, rig.cookie()).await;
        let session = Session::default();
        session.set(SESSION_ID_SESSION_KEY, rig.browser_session);
        let app = rig
            .streams(rig.context(rig.cookie()).await, session)
            .around(|ep, req| async move {
                let accepted = ep.call(req).await?.status() == StatusCode::SWITCHING_PROTOCOLS;
                Ok(if accepted {
                    StatusCode::IM_A_TEAPOT
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
                .into_response())
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = poem::listener::TcpAcceptor::from_tokio(listener).unwrap();
        let server = tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));

        let mut page = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /{client}/sessions/{id}/stream HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Connection: Upgrade, close\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        page.write_all(request.as_bytes()).await.unwrap();
        let mut answer = vec![0; 12];
        page.read_exact(&mut answer).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&answer), "HTTP/1.1 418");
        let user = rig.user().await;
        assert!(manager.lookup_user_session(id, &user).await.is_some());

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
        until(async || manager.lookup_user_session(id, &user).await.is_none()).await;
        server.abort();
    }

    #[tokio::test]
    async fn a_terminal_ends_after_a_failed_upgrade() {
        let rig = rig().await;
        ends_after_a_failed_upgrade(&rig, "web-ssh", &rig.ssh).await;
    }

    #[tokio::test]
    async fn a_desktop_ends_after_a_failed_upgrade() {
        let rig = rig().await;
        ends_after_a_failed_upgrade(&rig, "web-desktop", &rig.desktop).await;
    }

    /// Who asks for a client.
    struct Visitor {
        auth: RequestAuthorization,
        browser_session: Option<UserSessionId>,
        /// The request was passed on by another node.
        forwarded: bool,
    }

    impl Rig {
        /// The answers to a look at the client, to a WebSocket for it, and to its removal.
        async fn answers(&self, client: &str, id: UserSessionId, visitor: &Visitor) -> Vec<u16> {
            let (header, value) = if visitor.auth.is_session() {
                ("cookie", "warpgate-http-session=x")
            } else {
                ("x-warpgate-token", "x")
            };
            let ctx = self.context(visitor.auth.clone()).await;
            let session = Session::default();
            if let Some(id) = visitor.browser_session {
                session.set(SESSION_ID_SESSION_KEY, id);
            }
            let request = |method, stream: &str| {
                let mut req = Request::builder()
                    .method(method)
                    .uri_str(format!("/{client}/sessions/{id}{stream}"))
                    .header(header, value)
                    .finish();
                if visitor.forwarded {
                    req.extensions_mut().insert(ClusterPeer {
                        node_id: warpgate_common::NodeId(Uuid::new_v4()),
                    });
                }
                req
            };
            let api = self.app(ctx.clone(), session.clone());
            let streams = self.streams(ctx, session);
            vec![
                api.get_response(request(Method::GET, "")).await.status(),
                streams
                    .get_response(request(Method::GET, "/stream"))
                    .await
                    .status(),
                api.get_response(request(Method::DELETE, "")).await.status(),
            ]
            .into_iter()
            .map(|status| status.as_u16())
            .collect()
        }

        fn visitor(&self, browser_session: UserSessionId) -> Visitor {
            Visitor {
                auth: self.cookie(),
                browser_session: Some(browser_session),
                forwarded: false,
            }
        }

        fn token_visitor(&self) -> Visitor {
            Visitor {
                auth: self.token(),
                // Of a cookie sent along, which does not count.
                browser_session: Some(self.browser_session),
                forwarded: false,
            }
        }
    }

    /// Looked at and removed. The WebSocket is 400, as the request is not for an upgrade,
    /// which is looked at only once the client may be used.
    const SERVED: [u16; 3] = [200, 400, 204];
    const HIDDEN: [u16; 3] = [404, 404, 404];

    /// Another sign-in of the same user, and an API token of theirs, do not find it.
    #[tokio::test]
    async fn a_client_is_there_only_for_the_sign_in_it_was_opened_from() {
        let rig = rig().await;
        let other_sign_in = insert_open_user_session(&rig.services.db, rig.user_id).await;
        for client in ["web-ssh", "web-desktop"] {
            let id = rig.waiting(client, rig.cookie()).await;
            let mut without_session = rig.visitor(other_sign_in);
            without_session.browser_session = None;
            for visitor in [
                rig.visitor(other_sign_in),
                without_session,
                rig.token_visitor(),
            ] {
                assert_eq!(rig.answers(client, id, &visitor).await, HIDDEN);
            }
            assert!(user_session_open(&rig.services.db, id).await);

            let own = rig.visitor(rig.browser_session);
            assert_eq!(rig.answers(client, id, &own).await, SERVED);
        }
    }

    /// The node a request comes in at has checked it.
    #[tokio::test]
    async fn a_request_passed_on_by_another_node_is_served() {
        let rig = rig().await;
        for client in ["web-ssh", "web-desktop"] {
            let id = rig.waiting(client, rig.cookie()).await;
            let node = Visitor {
                auth: rig.cookie(),
                browser_session: None,
                forwarded: true,
            };
            assert_eq!(rig.answers(client, id, &node).await, SERVED);
        }
    }

    /// One opened with an API token is there for whatever its user signs in with.
    #[tokio::test]
    async fn a_client_opened_with_an_api_token_is_there_for_all_of_the_user() {
        let rig = rig().await;
        for client in ["web-ssh", "web-desktop"] {
            for visitor in [rig.visitor(rig.browser_session), rig.token_visitor()] {
                let id = rig.waiting(client, rig.token()).await;
                assert_eq!(rig.answers(client, id, &visitor).await, SERVED);
            }
        }
    }

    /// Nor is it asked for at the node that has it, or served from memory when it has
    /// just ended.
    #[tokio::test]
    async fn another_sign_in_is_not_told_where_a_client_is() {
        let rig = rig().await;
        let db = &rig.services.db;
        let other_sign_in = insert_open_user_session(db, rig.user_id).await;
        let id = rig.waiting("web-ssh", rig.cookie()).await;
        let node_id = warpgate_common::NodeId(Uuid::new_v4());
        // Nothing can be asked of it: that would be an error.
        Node::ActiveModel {
            id: Set(node_id),
            address: Set("127.0.0.1:1".into()),
            hostname: Set("other".into()),
            last_seen: Set(OffsetDateTime::now_utc()),
            tls_spki_sha256: Set(None),
            encryption_key_fingerprint: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        UserSession::ActiveModel {
            id: Set(id),
            node_id: Set(Some(node_id)),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        let other = rig.visitor(other_sign_in);
        assert_eq!(rig.answers("web-ssh", id, &other).await, HIDDEN);

        // The row is ended a moment before the client is gone from memory.
        UserSession::ActiveModel {
            id: Set(id),
            ended: Set(Some(OffsetDateTime::now_utc())),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        assert_eq!(rig.answers("web-ssh", id, &other).await, HIDDEN);
    }

    type Page = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    impl Rig {
        /// A page of the browser session with a WebSocket to the client.
        async fn page(
            &self,
            client: &str,
            id: UserSessionId,
            browser_session: UserSessionId,
        ) -> Result<Page, tungstenite::Error> {
            let session = Session::default();
            session.set(SESSION_ID_SESSION_KEY, browser_session);
            let app = self.streams(self.context(self.cookie()).await, session);
            let url = format!("{}/{client}/sessions/{id}/stream", serve(app).await);
            tokio_tungstenite::connect_async(url)
                .await
                .map(|(page, _)| page)
        }
    }

    /// What the page gets, up to the end of its WebSocket or a pause of a second.
    async fn received(page: &mut Page) -> Vec<String> {
        let mut received = vec![];
        while let Ok(Some(Ok(message))) =
            tokio::time::timeout(Duration::from_secs(1), page.next()).await
        {
            received.push(format!("{message}"));
            if message.is_close() {
                break;
            }
        }
        received
    }

    /// A client opened with an API token, with a page of each of two sign-ins. Signing out
    /// of one closes its page only.
    async fn page_ends_with_its_sign_in<S, M>(rig: &Rig, client: &str, manager: &ClientManager<S>)
    where
        S: ManagedSession + Deref<Target = WebSession<M>>,
        M: Sheddable + From<SessionPhase>,
    {
        let db = &rig.services.db;
        let sign_in = insert_open_user_session(db, rig.user_id).await;
        let id = rig.waiting(client, rig.token()).await;
        let mut page = rig.page(client, id, sign_in).await.unwrap();
        let mut other = rig.page(client, id, rig.browser_session).await.unwrap();
        assert!(!received(&mut page).await.is_empty());
        received(&mut other).await;

        close_logins(&rig.services, vec![sign_in]).await.unwrap();
        let last = received(&mut page).await;
        assert!(
            last.iter().any(|text| text.contains(LOGIN_ENDED)),
            "{last:?}"
        );
        assert!(received(&mut other).await.is_empty());
        let user = rig.user().await;
        let session = manager.lookup_user_session(id, &user).await.unwrap();
        assert!(!session.cancellation().is_cancelled());
        assert!(user_session_open(db, id).await);

        // One that was closed before its page could watch it.
        let refused = rig.page(client, id, sign_in).await.map(drop);
        assert!(
            matches!(&refused, Err(tungstenite::Error::Http(answer)) if answer.status() == 410),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn a_page_of_a_terminal_ends_with_its_own_sign_in() {
        let rig = rig().await;
        page_ends_with_its_sign_in(&rig, "web-ssh", &rig.ssh).await;
    }

    #[tokio::test]
    async fn a_page_of_a_desktop_ends_with_its_own_sign_in() {
        let rig = rig().await;
        page_ends_with_its_sign_in(&rig, "web-desktop", &rig.desktop).await;
    }

    #[derive(Clone, Copy, Debug)]
    enum EndedBy {
        StepUp,
        Recheck,
        OtherUser,
        RefusedSignIn,
    }

    /// A request that ends its own sign-in, and goes on in the same browser session: what
    /// was opened from the sign-in ends, a page is told, and what the request writes is
    /// stored.
    async fn ends_by_a_request(by: EndedBy) {
        #[poem::handler]
        async fn step_up(req: &Request, session: &Session) -> poem::Result<()> {
            crate::common::force_step_up(req, session).await?;
            session.set("after", true);
            Ok(())
        }
        #[poem::handler]
        fn go_on(session: &Session) {
            session.set("after", true);
        }
        #[poem::handler]
        async fn sign_in(
            req: &Request,
            session: &Session,
            ctx: poem::web::Data<&UnauthenticatedRequestContext>,
            user: poem::web::Data<&AuthStateUserInfo>,
        ) -> poem::Result<&'static str> {
            let signed_in = crate::common::authorize_session(req, ctx.0, user.0.clone()).await;
            session.set("after", true);
            match signed_in {
                Ok(()) => Ok("signed in"),
                Err(WarpgateError::UserNoLongerAdmitted) => Ok("refused"),
                Err(error) => Err(error.into()),
            }
        }

        let rig = rig().await;
        rig.services.config.lock().await.store.http.client_ip_header =
            Some("x-test-client-ip".into());
        let db = &rig.services.db;
        let (browser_session, user_id) = (rig.browser_session, rig.user_id);
        let seed = poem::endpoint::make_sync(move |req| {
            let session = req.extensions().get::<Session>().unwrap();
            session.set(SESSION_ID_SESSION_KEY, browser_session);
            session.set_auth(SessionAuthorization::User {
                user_id,
                username: "alice".into(),
            });
        });
        let signs_in = AuthStateUserInfo {
            id: match by {
                EndedBy::OtherUser => UserId(Uuid::new_v4()),
                _ => user_id,
            },
            username: match by {
                EndedBy::OtherUser => "bob".into(),
                _ => "alice".into(),
            },
        };
        if matches!(by, EndedBy::OtherUser) {
            insert_user(db, signs_in.id, &signs_in.username).await;
        }
        let sign_ins = SignIns::new(&rig);
        let storage = sign_ins.storage.clone();
        let client = TestClient::new(
            Route::new()
                .at("/seed", seed)
                .at("/sign-in", poem::post(sign_in).data(signs_in))
                .at("/step-up", poem::get(step_up))
                .at(
                    "/recheck",
                    poem::get(go_on).with(crate::middleware::TicketMiddleware::new()),
                )
                .data(sign_ins.store.clone())
                .data(UnauthenticatedRequestContext::new(rig.services.clone()).await)
                .data(storage.clone())
                .with(ServerSession::new(session_cookie_config(), storage)),
        );
        let seeded = client.get("/seed").send().await;
        seeded.assert_status_is_ok();
        let cookie = seeded.0.headers()["set-cookie"].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_owned();
        let stored = async || {
            let mut rows = HttpSession::Entity::find().all(db).await.unwrap();
            assert_eq!(rows.len(), 1, "{by:?}: the stored browser session");
            rows.remove(0)
        };
        let before = stored().await;
        assert_eq!(before.user_session_id, Some(browser_session));

        // Known here from an earlier request, and in use, so that this node closes it too.
        let known = Session::default();
        known.set(SESSION_ID_SESSION_KEY, browser_session);
        known.set_auth(SessionAuthorization::User {
            user_id,
            username: "alice".into(),
        });
        let _in_use = sign_ins.earlier_request(&rig, &known).await;

        let id = rig.waiting("web-ssh", rig.cookie()).await;
        let mut page = rig.page("web-ssh", id, browser_session).await.unwrap();
        assert!(!received(&mut page).await.is_empty());

        let path = match by {
            EndedBy::StepUp => "/step-up",
            EndedBy::OtherUser => "/sign-in",
            EndedBy::Recheck | EndedBy::RefusedSignIn => {
                User::ActiveModel {
                    id: Set(user_id),
                    allowed_ip_ranges: Set(serde_json::json!(["203.0.113.0/24"])),
                    ..Default::default()
                }
                .update(db)
                .await
                .unwrap();
                match by {
                    EndedBy::Recheck => "/recheck",
                    _ => "/sign-in",
                }
            }
        };
        let ask = async || {
            let request = match path {
                "/sign-in" => client.post(path),
                _ => client.get(path),
            };
            request
                .header("cookie", &cookie)
                .header("x-test-client-ip", "198.51.100.7")
                .send()
                .await
        };

        // An end that fails is told, and leaves the browser with its sign-in.
        db.execute_unprepared(
            "CREATE TRIGGER fail_end BEFORE UPDATE OF ended ON user_sessions \
             BEGIN SELECT RAISE(ABORT, 'x'); END",
        )
        .await
        .unwrap();
        ask().await.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(stored().await, before);
        assert!(user_session_open(db, browser_session).await);
        db.execute_unprepared("DROP TRIGGER fail_end")
            .await
            .unwrap();

        // The next request ends it.
        let resp = ask().await;
        resp.assert_status_is_ok();
        let answer = resp.0.into_body().into_string().await.unwrap();
        match by {
            EndedBy::OtherUser => assert_eq!(answer, "signed in"),
            EndedBy::RefusedSignIn => assert_eq!(answer, "refused"),
            _ => {}
        }

        assert!(!user_session_open(db, browser_session).await);
        assert!(!user_session_open(db, id).await);
        let last = received(&mut page).await;
        assert!(
            last.iter().any(|text| text.contains(LOGIN_ENDED)),
            "{by:?}: the page got {last:?}"
        );
        let user = rig.user().await;
        until(async || rig.ssh.lookup_user_session(id, &user).await.is_none()).await;
        // The store hears of the close as well, and leaves what the request wrote.
        let closed = |values: &HashMap<&'static str, String>| {
            values
                .get("message")
                .is_some_and(|text| text == "Removed HTTP session")
                && values.get("id") == Some(&browser_session.to_string())
        };
        until(async || log_events().lock().unwrap().iter().any(closed)).await;
        let after = stored().await;
        if matches!(by, EndedBy::OtherUser) {
            let new = after.user_session_id.unwrap();
            assert_ne!(new, browser_session);
            assert!(user_session_open(db, new).await);
            assert!(after.data.contains("bob"), "{}", after.data);
            return;
        }
        assert_eq!(after.id, before.id);
        assert_eq!(after.user_session_id, None);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&after.data).unwrap(),
            serde_json::json!({"after": true})
        );
    }

    #[tokio::test]
    async fn a_terminal_ends_with_a_forced_step_up() {
        ends_by_a_request(EndedBy::StepUp).await;
    }

    #[tokio::test]
    async fn a_terminal_ends_with_a_sign_in_that_is_no_longer_admitted() {
        ends_by_a_request(EndedBy::Recheck).await;
    }

    #[tokio::test]
    async fn a_terminal_ends_when_another_user_signs_in_on_its_browser_session() {
        ends_by_a_request(EndedBy::OtherUser).await;
    }

    #[tokio::test]
    async fn a_terminal_ends_with_a_sign_in_that_is_refused_a_renewal() {
        ends_by_a_request(EndedBy::RefusedSignIn).await;
    }

    /// The question about a target's host key waits for an answer while any page is
    /// attached, and is a no once the last has gone.
    #[tokio::test]
    async fn a_host_key_question_waits_for_the_last_page() {
        use futures::SinkExt;

        let rig = rig().await;
        let id = rig.waiting("web-ssh", rig.cookie()).await;
        let terminal = rig
            .ssh
            .lookup_user_session(id, &rig.user().await)
            .await
            .unwrap();
        let ask = async || {
            let (reply, answer) = tokio::sync::oneshot::channel();
            terminal
                .set_pending_host_key(PendingHostKey { reply })
                .await;
            answer
        };
        let leave = async |mut page: Page| {
            page.close(None).await.unwrap();
            while page.next().await.is_some() {}
        };
        let page = async || rig.page("web-ssh", id, rig.browser_session).await.unwrap();
        let (first, mut second) = (page().await, page().await);
        // The stream loop takes input once both are attached.
        received(&mut second).await;

        let mut answer = ask().await;
        leave(first).await;
        let early = tokio::time::timeout(Duration::from_millis(200), &mut answer).await;
        assert!(early.is_err(), "answered with a page left: {early:?}");
        second
            .send(tungstenite::Message::text(r#"{"type":"accept_host_key"}"#))
            .await
            .unwrap();
        assert_eq!(answer.await, Ok(true));

        let answer = ask().await;
        leave(second).await;
        let last = tokio::time::timeout(Duration::from_secs(5), answer).await;
        assert_eq!(last.expect("no answer after the last page"), Ok(false));
    }

    /// Also at the fixed end of the sign-in. The cookie sent along with an API token is
    /// not what the request is made with.
    #[tokio::test]
    async fn a_login_is_watched_up_to_its_fixed_end() {
        let rig = rig().await;
        let request = |ends_at| {
            let mut req = Request::default();
            let session = Session::default();
            session.set(SESSION_ID_SESSION_KEY, rig.browser_session);
            req.extensions_mut().insert(session);
            req.extensions_mut()
                .insert(SessionKeepalive::new(Arc::default()).ending_at(ends_at));
            req
        };
        let soon = Some(std::time::SystemTime::now() + Duration::from_millis(50));
        let ctx = rig.context(rig.cookie()).await;
        let mut login = LoginWatch::start(&request(soon), &ctx).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), login.ended())
            .await
            .expect("at the fixed end");

        let ctx = rig.context(rig.token()).await;
        let mut token = LoginWatch::start(&request(None), &ctx).await.unwrap();
        close_logins(&rig.services, vec![rig.browser_session])
            .await
            .unwrap();
        let ended = tokio::time::timeout(Duration::from_millis(100), token.ended()).await;
        assert!(ended.is_err());
    }

    /// More closes at once than wait for a watch are no end of a sign-in that is open, and
    /// one that has ended is found long before the next regular read.
    #[tokio::test]
    async fn a_watch_that_missed_closes_reads_whether_its_sign_in_is_open() {
        let rig = rig().await;
        let db = &rig.services.db;
        let watch = async |browser_session| {
            let closes = rig.services.state.lock().await.watch_closes();
            let user = Some(rig.user_id);
            LoginWatch::new(closes, db.clone(), browser_session, user, None)
        };
        let fall_behind = async || {
            for _ in 0..1000 {
                let ids = vec![UserSessionId(Uuid::new_v4())];
                let scope = SessionsFilter::Sessions { ids };
                State::close_local_sessions(&rig.services.state, &scope).await;
            }
        };
        let mut login = watch(Some(rig.browser_session)).await;
        let mut user_only = watch(None).await;
        fall_behind().await;
        let early = tokio::time::timeout(Duration::from_millis(300), login.ended()).await;
        assert!(early.is_err(), "ended with the sign-in still open");
        // No row tells of a close of all the user's sessions.
        let done = AtomicBool::new(false);
        tokio::time::timeout(Duration::from_secs(5), user_only.closed(None, &done))
            .await
            .expect("goes on, though the user may have been closed");

        revoke(db, rig.browser_session).await.unwrap();
        fall_behind().await;
        tokio::time::timeout(Duration::from_secs(5), login.ended())
            .await
            .expect("not found in the database");
    }

    /// The requests to approve a sign-in are told to a page only until its browser session
    /// is closed.
    #[tokio::test]
    async fn the_stream_of_sign_in_requests_ends_with_its_sign_in() {
        let rig = rig().await;
        let session = Session::default();
        session.set(SESSION_ID_SESSION_KEY, rig.browser_session);
        let app = Route::new()
            .at("/", crate::api::auth::api_get_web_auth_requests_stream)
            .with(AddData::new(rig.context(rig.cookie()).await))
            .with(AddData::new(session));
        let url = serve(app).await;
        let (mut page, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(300), page.next()).await;
        assert!(early.is_err(), "{early:?}");

        close_logins(&rig.services, vec![rig.browser_session])
            .await
            .unwrap();
        let last = tokio::time::timeout(Duration::from_secs(5), page.next())
            .await
            .expect("goes on after the sign-out");
        assert!(!matches!(&last, Some(Ok(message)) if !message.is_close()));
        let again = tokio_tungstenite::connect_async(&url).await.map(drop);
        assert!(
            matches!(&again, Err(tungstenite::Error::Http(answer)) if answer.status() == 410),
            "{again:?}"
        );
    }

    /// The address of a server with `app`.
    async fn serve(app: impl Endpoint + 'static) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = poem::listener::TcpAcceptor::from_tokio(listener).unwrap();
        tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));
        format!("ws://{addr}")
    }

    /// A node that takes connections of its own cluster only, and echoes on every WebSocket.
    /// Its row, by which others reach it, is in the database of `services`.
    async fn echoing_node(services: &Services) -> warpgate_common::NodeId {
        use futures::SinkExt;
        use poem::FromRequest;
        use poem::listener::{Acceptor, Listener, TcpListener};
        use poem::web::websocket::WebSocket;
        use warpgate_common_http::cluster_tls::{
            ClusterAwareTlsConfigs, PeerRegistry, cluster_aware_tls_acceptor,
        };
        use warpgate_tls::{TlsCertificateAndPrivateKey, TlsCertificateBundle, TlsPrivateKey};

        struct Everyone(warpgate_common::NodeId);

        impl PeerRegistry for Everyone {
            async fn node_for_pin(&self, _pin: String) -> Option<warpgate_common::NodeId> {
                Some(self.0)
            }
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let identity = warpgate_core::cluster::Cluster::new(services.db.clone(), 0)
            .await
            .unwrap()
            .tls_identity
            .clone();
        let public = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let public = TlsCertificateAndPrivateKey {
            certificate: TlsCertificateBundle::from_bytes(public.cert.pem().into_bytes()).unwrap(),
            private_key: TlsPrivateKey::from_bytes(public.signing_key.serialize_pem().into_bytes())
                .unwrap(),
        };
        let configs =
            ClusterAwareTlsConfigs::new(vec![public], &identity, || Box::pin(async { Ok(false) }))
                .unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let addr = *tcp.local_addr()[0].as_socket_addr().unwrap();
        let node_id = warpgate_common::NodeId(Uuid::new_v4());
        Node::ActiveModel {
            id: Set(node_id),
            address: Set(addr.to_string()),
            hostname: Set("other".into()),
            last_seen: Set(OffsetDateTime::now_utc()),
            tls_spki_sha256: Set(Some(identity.spki_sha256_hex.clone())),
            encryption_key_fingerprint: Set(None),
        }
        .insert(&services.db)
        .await
        .unwrap();
        let registry = Arc::new(Everyone(services.cluster.node_id));
        let acceptor = cluster_aware_tls_acceptor(tcp, false, configs, registry);
        let echo = poem::endpoint::make(|req: Request| async move {
            let ws = WebSocket::from_request_without_body(&req).await?;
            let echo = ws.on_upgrade(|mut socket| async move {
                while let Some(Ok(message)) = socket.next().await {
                    if socket.send(message).await.is_err() {
                        break;
                    }
                }
            });
            Ok::<_, poem::Error>(echo.into_response())
        });
        tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(echo));
        node_id
    }

    /// An `http.cookie_max_age` that passes while a test waits.
    const COOKIE_MAX_AGE: Duration = Duration::from_millis(500);

    /// The browser sessions that this node knows, and those that are stored.
    struct SignIns {
        store: Arc<tokio::sync::Mutex<SessionStore>>,
        storage: SharedSessionStorage,
    }

    impl SignIns {
        fn new(rig: &Rig) -> Self {
            Self {
                store: SessionStore::new(),
                storage: SharedSessionStorage::new(rig.services.db.clone()),
            }
        }

        /// The browser session `id`, stored, and not known here.
        async fn insert(&self, rig: &Rig, id: UserSessionId) -> Session {
            let now = OffsetDateTime::now_utc();
            HttpSession::ActiveModel {
                id: Set(id.to_string()),
                expires: Set(Some(now + Duration::from_secs(3600))),
                data: Set("{}".into()),
                updated: Set(now),
                user_session_id: Set(Some(id)),
                signed_in_at: Set(Some(now)),
                ..Default::default()
            }
            .insert(&rig.services.db)
            .await
            .unwrap();
            let session = Session::default();
            session.set(SESSION_ID_SESSION_KEY, id);
            session.set_auth(SessionAuthorization::User {
                user_id: rig.user_id,
                username: "alice".into(),
            });
            session
        }

        /// An earlier request that makes `session` known here: a sign-in, or one to a web
        /// target. Those of the web UI do not.
        async fn earlier_request(&self, rig: &Rig, session: &Session) -> UserBoundHandle {
            let mut earlier = Request::builder()
                .header("cookie", "warpgate-http-session=x")
                .finish();
            earlier.extensions_mut().insert(session.clone());
            let ctx = UnauthenticatedRequestContext::new(rig.services.clone()).await;
            let mut store = self.store.lock().await;
            store.handle_for_request(&earlier, &ctx).await.unwrap()
        }

        /// The address of a server with `app` for requests in `session`, which count as
        /// they do in `lib.rs`.
        async fn serve(&self, app: impl Endpoint + 'static, session: Session) -> String {
            let store = self.store.clone();
            let app = app
                .around(move |ep, req| {
                    let store = store.clone();
                    async move {
                        let req = store.lock().await.process_request(req).await?;
                        ep.call(req).await
                    }
                })
                .with(AddData::new(session));
            serve(app).await
        }

        /// Once `COOKIE_MAX_AGE` has passed, what `lib.rs` does once a minute.
        async fn clean_up_when_idle(&self) {
            tokio::time::sleep(COOKIE_MAX_AGE + Duration::from_millis(100)).await;
            let live = {
                let mut store = self.store.lock().await;
                store.vacuum(COOKIE_MAX_AGE);
                store.live_session_ids()
            };
            self.storage.touch(&live).await.unwrap();
            self.storage.gc(COOKIE_MAX_AGE).await.unwrap();
        }
    }

    /// Somebody who works only in a terminal of another node is not idle: with an
    /// `http.cookie_max_age` that has passed since the last request, and long before the
    /// fixed end of the sign-in, the clean-up of this node leaves the browser session. Once
    /// the terminal's page is gone, the clean-up ends it.
    async fn terminal_on_another_node_keeps_its_sign_in_in_use(known_here: bool) {
        use futures::SinkExt;

        let rig = rig().await;
        let db = &rig.services.db;
        let shown = insert_open_user_session(db, rig.user_id).await;
        UserSession::ActiveModel {
            id: Set(shown),
            node_id: Set(Some(echoing_node(&rig.services).await)),
            opened_from: Set(Some(rig.browser_session)),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        let sign_ins = SignIns::new(&rig);
        let session = sign_ins.insert(&rig, rig.browser_session).await;
        if known_here {
            drop(sign_ins.earlier_request(&rig, &session).await);
        }
        let ctx = rig.context(rig.cookie()).await;
        let app = rig.streams(ctx, session.clone());

        let url = sign_ins.serve(app, session).await;
        let url = format!("{url}/web-ssh/sessions/{shown}/stream");
        let (mut page, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        sign_ins.clean_up_when_idle().await;
        assert!(
            user_session_open(db, rig.browser_session).await,
            "the clean-up ended a sign-in in use"
        );
        page.send(tungstenite::Message::text("still here"))
            .await
            .unwrap();
        let echo = page.next().await.unwrap().unwrap();
        assert_eq!(echo, tungstenite::Message::text("still here"));

        page.close(None).await.unwrap();
        while page.next().await.is_some() {}
        sign_ins.clean_up_when_idle().await;
        assert!(!user_session_open(db, rig.browser_session).await);
        for id in [rig.browser_session, shown] {
            assert!(is_closed(db, id).await.unwrap(), "closed by the clean-up");
        }
    }

    #[tokio::test]
    async fn a_terminal_on_another_node_keeps_its_sign_in_in_use() {
        terminal_on_another_node_keeps_its_sign_in_in_use(true).await;
    }

    /// The user signed in on another node, or this one has been restarted since.
    #[tokio::test]
    async fn a_terminal_keeps_a_sign_in_in_use_that_this_node_does_not_know() {
        terminal_on_another_node_keeps_its_sign_in_in_use(false).await;
    }

    /// Two recordings in progress: one of this node, kept in `folder`, and one of the node
    /// `other`.
    async fn recordings(
        rig: &Rig,
        folder: &std::path::Path,
        other: warpgate_common::NodeId,
    ) -> (TerminalRecorder, [Uuid; 2]) {
        let db = &rig.services.db;
        let mut parameters = Parameters::Entity::get(db)
            .await
            .unwrap()
            .into_active_model();
        parameters.recordings_enable = Set(true);
        let disk = RecordingsStorageConfig::Disk(RecordingsDiskConfig {
            path: folder.to_string_lossy().into_owned(),
        });
        parameters.recordings_storage = Set(serde_json::to_string(&disk).unwrap());
        parameters.update(db).await.unwrap();

        let shown = TargetSessionId(Uuid::new_v4());
        TargetSession::ActiveModel {
            id: Set(shown),
            user_session_id: Set(insert_open_user_session(db, rig.user_id).await),
            target_snapshot: Set("{}".into()),
            target_id: Set(rig.ssh_target),
            started: Set(OffsetDateTime::now_utc()),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        let owner = RecordingOwner {
            protocol: "test",
            user: "alice".into(),
            target: "t".into(),
        };
        let recorder = rig
            .services
            .recordings
            .start_for::<TerminalRecorder, _>(&owner, &shown, ())
            .await
            .unwrap()
            .unwrap();
        let here = Recording::Entity::find().one(db).await.unwrap().unwrap();
        let there = Uuid::new_v4();
        Recording::ActiveModel {
            id: Set(there),
            name: Set("there".into()),
            node_id: Set(Some(other)),
            ..here.clone().into_active_model()
        }
        .insert(db)
        .await
        .unwrap();
        (recorder, [here.id, there])
    }

    /// What a page has open by itself does not keep the sign-in in use: the clean-up ends
    /// the browser session although the lists and live views are open, on this node and on
    /// another one. No notice is sent then, and each of them closes once its row is read.
    #[tokio::test]
    async fn the_streams_of_a_page_leave_an_idle_sign_in_to_end() {
        let rig = rig().await;
        let db = &rig.services.db;
        let role = AdminRole::Entity::find()
            .filter(AdminRole::Column::Builtin.eq(true))
            .one(db)
            .await
            .unwrap()
            .unwrap();
        UserAdminRoleAssignment::ActiveModel {
            user_id: Set(rig.user_id),
            admin_role_id: Set(role.id),
        }
        .insert(db)
        .await
        .unwrap();
        let folder = std::env::temp_dir().join(format!("warpgate-test-{}", Uuid::new_v4()));
        let other_node = echoing_node(&rig.services).await;
        let (_recorder, [here, there]) = recordings(&rig, &folder, other_node).await;

        let sign_ins = SignIns::new(&rig);
        let mut pages = vec![];
        for path in [
            "/sign-ins".to_owned(),
            "/admin/sessions/changes".to_owned(),
            "/admin/session-approvals/changes".to_owned(),
            format!("/admin/recordings/{here}/stream"),
            format!("/admin/recordings/{there}/stream"),
        ] {
            let id = insert_open_user_session(db, rig.user_id).await;
            let session = sign_ins.insert(&rig, id).await;
            drop(sign_ins.earlier_request(&rig, &session).await);
            let app = Route::new()
                .at(
                    "/sign-ins",
                    crate::api::auth::api_get_web_auth_requests_stream,
                )
                .nest("/admin", warpgate_admin::admin_api_app())
                .with(AddData::new(rig.context(rig.cookie()).await));
            let url = format!("{}{path}", sign_ins.serve(app, session).await);
            let (page, _) = tokio_tungstenite::connect_async(url).await.unwrap();
            pages.push((path, id, page));
        }
        sign_ins.clean_up_when_idle().await;

        let mut wrong = vec![];
        for (path, id, page) in &mut pages {
            // The live view first says what it shows.
            while let Ok(message) =
                tokio::time::timeout(Duration::from_millis(50), page.next()).await
            {
                if !matches!(message, Some(Ok(tungstenite::Message::Text(_)))) {
                    wrong.push(format!("{path}: closed early: {message:?}"));
                    break;
                }
            }
            if user_session_open(db, *id).await {
                wrong.push(format!("{path}: keeps its sign-in in use"));
            }
        }
        let late = run_on_paused_clock(db, async move {
            let mut late = vec![];
            let by = tokio::time::Instant::now() + REAP_INTERVAL * 2;
            for (path, _, page) in &mut pages {
                if tokio::time::timeout_at(by, page.next())
                    .await
                    .is_ok_and(|last| !matches!(last, Some(Ok(message)) if !message.is_close()))
                {
                    continue;
                }
                late.push(format!("{path}: goes on after its sign-in"));
            }
            late
        })
        .await;
        wrong.extend(late);
        tokio::fs::remove_dir_all(&folder).await.unwrap();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
