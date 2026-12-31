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
    let owner = web_client_session_owner(ctx, session_id).await?;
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
    let owner = web_client_session_owner(ctx, session_id).await?;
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
    use std::sync::Arc;
    use std::time::Duration;

    use poem::middleware::AddData;
    use poem::test::{TestClient, TestResponse};
    use poem::{Endpoint, EndpointExt, IntoEndpoint, IntoResponse, Route};
    use poem_openapi::OpenApiService;
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait};
    use time::OffsetDateTime;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;
    use warpgate_common::{RoleId, UserId};
    use warpgate_common_http::auth::{
        AuthenticatedRequestContext, FullUserAuthorization, UnauthenticatedRequestContext,
    };
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
    use warpgate_core::Services;
    use warpgate_db_entities::SessionApprovalRequest::ApprovalRequestStatus;
    use warpgate_db_entities::{
        Role, SessionApprovalRequest, Target, TargetRoleAssignment, User, UserRoleAssignment,
        UserSession,
    };
    use warpgate_web_desktop::WebDesktopClientManager;
    use warpgate_web_ssh::WebSshClientManager;

    use super::*;
    use crate::api::common::{close_logins, forward_ws_to_session_owner};
    use crate::session::SESSION_ID_SESSION_KEY;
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

        fn app(&self, ctx: AuthenticatedRequestContext, session: Session) -> impl Endpoint {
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
}
