//! The WebSockets of the administration pages end with the browser session they
//! were opened from.
use std::time::Duration;

use futures::StreamExt;
use poem::listener::{Acceptor, Listener, TcpListener};
use poem::session::Session;
use poem::{EndpointExt, Server};
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, IntoActiveModel, QueryFilter};
use tokio_tungstenite::tungstenite::{Error, Message};
use uuid::Uuid;
use warpgate_common::UserSessionId;
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::recordings::{RecordingOwner, TerminalRecorder};
use warpgate_core::{Services, SessionsFilter, State};
use warpgate_db_entities::Parameters::{RecordingsDiskConfig, RecordingsStorageConfig};
use warpgate_db_entities::{
    AdminRole, HttpSession, Parameters, Recording, TargetSession, UserAdminRoleAssignment,
};

use crate::api::test_support::{
    context, insert_session_of, insert_session_on, insert_target, insert_user, services, setup_db,
};

type Page =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A recording in progress, kept in `folder`, and its id.
async fn recording(services: &Services, folder: &std::path::Path) -> (TerminalRecorder, Uuid) {
    let mut parameters = Parameters::Entity::get(&services.db)
        .await
        .unwrap()
        .into_active_model();
    parameters.recordings_enable = Set(true);
    let storage = RecordingsStorageConfig::Disk(RecordingsDiskConfig {
        path: folder.to_string_lossy().into_owned(),
    });
    parameters.recordings_storage = Set(serde_json::to_string(&storage).unwrap());
    parameters.update(&services.db).await.unwrap();
    let target = insert_target(&services.db, "t").await;
    insert_session_on(&services.db, &[target.id]).await;
    let shown = TargetSession::Entity::find()
        .one(&services.db)
        .await
        .unwrap()
        .unwrap();
    let owner = RecordingOwner {
        protocol: "test",
        user: "alice".into(),
        target: "t".into(),
    };
    let recorder = services
        .recordings
        .start_for::<TerminalRecorder, _>(&owner, &shown.id, ())
        .await
        .unwrap()
        .unwrap();
    let recording = Recording::Entity::find()
        .one(&services.db)
        .await
        .unwrap()
        .unwrap();
    (recorder, recording.id)
}

/// Closes one session as every close is done: its row first, then the notice.
async fn close(services: &Services, id: UserSessionId) {
    let scope = SessionsFilter::Sessions { ids: vec![id] };
    scope.revoke(&services.db).await.unwrap();
    State::close_local_sessions(&services.state, &scope).await;
}

async fn open(
    services: &Services,
    auth: &RequestAuthorization,
    browser_session: UserSessionId,
    path: &str,
) -> Result<Page, Error> {
    let session = Session::default();
    session.set(HttpSession::SESSION_ID_DATA_KEY, browser_session);
    let app = crate::admin_api_app()
        .data(context(services, auth.clone()).await)
        .data(session);
    let tcp = TcpListener::bind("127.0.0.1:0")
        .into_acceptor()
        .await
        .unwrap();
    let port = tcp.local_addr()[0].as_socket_addr().unwrap().port();
    tokio::spawn(Server::new_with_acceptor(tcp).run(app));
    tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}{path}"))
        .await
        .map(|(page, _)| page)
}

/// The list of sessions, the approval requests and the live view of a recording
/// are closed when the browser session is, but not when another one of the user
/// is. In a browser session that has ended, none is opened.
#[tokio::test]
async fn the_streams_of_a_page_end_with_its_sign_in() {
    let db = setup_db().await;
    let services = services(&db, &[]).await;
    let user = insert_user(&db, "alice").await;
    let role = AdminRole::Entity::find()
        .filter(AdminRole::Column::Builtin.eq(true))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    UserAdminRoleAssignment::ActiveModel {
        user_id: Set(user.id),
        admin_role_id: Set(role.id),
    }
    .insert(&db)
    .await
    .unwrap();
    let auth = RequestAuthorization::Session(SessionAuthorization::User {
        user_id: user.id,
        username: "alice".into(),
    });
    let folder = std::env::temp_dir().join(format!("warpgate-test-{}", Uuid::new_v4()));
    let (_recorder, recording) = recording(&services, &folder).await;

    let mut wrong = vec![];
    for path in [
        "/sessions/changes".to_owned(),
        "/session-approvals/changes".to_owned(),
        format!("/recordings/{recording}/stream"),
    ] {
        let browser_session = insert_session_of(&db, user.id, &[]).await;
        let another = insert_session_of(&db, user.id, &[]).await;
        let mut page = open(&services, &auth, browser_session, &path)
            .await
            .unwrap();
        // Up to a pause: the live view first says what it shows.
        let mut quiet_for = async |pause| loop {
            match tokio::time::timeout(pause, page.next()).await {
                Ok(Some(Ok(message))) if !message.is_close() => {
                    assert!(matches!(message, Message::Text(_)), "{message:?}");
                }
                Ok(_) => return false,
                Err(_) => return true,
            }
        };
        let pause = Duration::from_millis(400);
        assert!(quiet_for(pause).await, "{path}: ended at once");
        close(&services, another).await;
        assert!(quiet_for(pause).await, "{path}: ended with another sign-in");
        close(&services, browser_session).await;
        // Expected, so with time to spare, but before the next regular read of the row.
        if quiet_for(Duration::from_secs(10)).await {
            wrong.push(format!("{path}: goes on"));
        }

        match open(&services, &auth, browser_session, &path).await {
            Err(Error::Http(answer)) if answer.status() == 410 => {}
            other => wrong.push(format!("{path}: opened again: {other:?}")),
        }
    }
    tokio::fs::remove_dir_all(&folder).await.unwrap();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
