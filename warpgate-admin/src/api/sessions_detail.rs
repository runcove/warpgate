use poem::session::Session;
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use uuid::Uuid;
use warpgate_common::{AdminPermission, UserSessionId, WarpgateError};
use warpgate_core::{SessionsFilter, UserSessionSnapshot};
use warpgate_db_entities::{HttpSession, Recording, TargetSession, UserSession};

use super::AdminContext;
use super::common::{SessionClose, limited_session_scope, session_close_for_caller};
use super::sessions_list::{limited_caller_sessions, user_session_snapshots};

pub struct Api;

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum GetSessionResponse {
    #[oai(status = 200)]
    Ok(Json<UserSessionSnapshot>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetSessionRecordingsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<Recording::Model>>),
}

#[derive(ApiResponse)]
enum CloseSessionResponse {
    #[oai(status = 201)]
    Ok,
    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(path = "/sessions/:id", method = "get", operation_id = "get_session")]
    async fn api_get_session(
        &self,
        admin: AdminContext,
        id: Path<UserSessionId>,
    ) -> Result<GetSessionResponse, WarpgateError> {
        admin.require(AdminPermission::SessionsView)?;

        let db = &admin.services().db;

        let mut q = UserSession::Entity::find_by_id(id.0);
        let scope = limited_session_scope(&admin).await?;
        if let Some(scope) = scope.as_ref() {
            q = q.filter(limited_caller_sessions(scope));
        }
        let Some(session) = q.one(db).await? else {
            return Ok(GetSessionResponse::NotFound);
        };
        let Some(snapshot) = user_session_snapshots(
            db,
            vec![session],
            scope.as_ref().map(|scope| &scope.own_target_ids),
        )
        .await?
        .into_iter()
        .next() else {
            return Ok(GetSessionResponse::NotFound);
        };
        Ok(GetSessionResponse::Ok(Json(snapshot)))
    }

    #[oai(
        path = "/sessions/:id/recordings",
        method = "get",
        operation_id = "get_session_recordings"
    )]
    async fn api_get_session_recordings(
        &self,
        admin: AdminContext,
        id: Path<UserSessionId>,
    ) -> Result<GetSessionRecordingsResponse, WarpgateError> {
        admin.require(AdminPermission::RecordingsView)?;

        let db = &admin.services().db;
        let target_session_ids = TargetSession::Entity::find()
            .select_only()
            .column(TargetSession::Column::Id)
            .filter(TargetSession::Column::UserSessionId.eq(id.0))
            .into_tuple::<Uuid>()
            .all(db)
            .await?;
        let recordings = if target_session_ids.is_empty() {
            vec![]
        } else {
            Recording::Entity::find()
                .order_by_desc(Recording::Column::Started)
                .filter(Recording::Column::SessionId.is_in(target_session_ids))
                .all(db)
                .await?
        };
        Ok(GetSessionRecordingsResponse::Ok(Json(recordings)))
    }

    #[oai(
        path = "/sessions/:id/close",
        method = "post",
        operation_id = "close_session"
    )]
    async fn api_close_session(
        &self,
        admin: AdminContext,
        id: Path<UserSessionId>,
        browser_session: &Session,
    ) -> poem::Result<CloseSessionResponse> {
        admin.require(AdminPermission::SessionsTerminate)?;

        let session = UserSession::Entity::find_by_id(id.0)
            .one(&admin.services().db)
            .await
            .map_err(WarpgateError::from)?;
        let Some(session) = session.filter(|session| session.ended.is_none()) else {
            return Ok(CloseSessionResponse::NotFound);
        };
        match session_close_for_caller(&admin, "close session", &session).await? {
            SessionClose::Whole => {}
        }

        admin
            .services()
            .close_sessions(SessionsFilter::Sessions { ids: vec![id.0] })
            .await
            .map_err(poem::error::InternalServerError)?;

        if browser_session.get::<UserSessionId>(HttpSession::SESSION_ID_DATA_KEY) == Some(id.0) {
            browser_session.purge();
        }

        Ok(CloseSessionResponse::Ok)
    }
}

#[cfg(test)]
mod own_target_tests {
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_session_of, insert_session_on, insert_ssh_target, insert_user_with_role,
        services, setup_db, user_token_for,
    };

    #[tokio::test]
    async fn a_limited_caller_sees_and_closes_only_sessions_on_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;
        let on_own = insert_session_on(&db, &[own.id]).await;
        let on_other = insert_session_on(&db, &[other.id]).await;
        let mixed = insert_session_on(&db, &[own.id, other.id]).await;
        let on_none = insert_session_on(&db, &[]).await;
        let svc = || user_token_for("svc", svc_id);

        // Detail: a session touching an own target is visible, without its
        // other targets; another account's session, or a target-less one of a
        // user outside the prefix, is not.
        for (id, visible) in [
            (on_own, true),
            (on_other, false),
            (mixed, true),
            (on_none, false),
        ] {
            let admin = admin_as(&services, svc()).await;
            let got = Api.api_get_session(admin, Path(id)).await.unwrap();
            assert_eq!(matches!(got, GetSessionResponse::Ok(_)), visible, "{id:?}");
            if let GetSessionResponse::Ok(snapshot) = got {
                assert!(
                    snapshot
                        .0
                        .target_sessions
                        .iter()
                        .all(|target| target.target_id == own.id),
                    "{id:?}"
                );
            }
            let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
            let got = Api.api_get_session(admin, Path(id)).await.unwrap();
            assert!(matches!(got, GetSessionResponse::Ok(_)), "{id:?}");
        }

        // Close: refused unless every target session is on an own target
        // (a target-less session here belongs to a user outside the prefix).
        // A session shared with another instance is told apart (409) from one
        // the caller may not see at all (403).
        for (id, status) in [
            (on_other, poem::http::StatusCode::FORBIDDEN),
            (mixed, poem::http::StatusCode::CONFLICT),
            (on_none, poem::http::StatusCode::FORBIDDEN),
        ] {
            let admin = admin_as(&services, svc()).await;
            let err = Api
                .api_close_session(admin, Path(id), &Session::default())
                .await
                .err()
                .unwrap_or_else(|| panic!("{id:?} was closed"));
            assert_eq!(err.status(), status, "{id:?}");
            assert!(!ended(&db, id).await, "{id:?}");
        }
        let admin = admin_as(&services, svc()).await;
        assert!(matches!(
            Api.api_close_session(admin, Path(on_own), &Session::default())
                .await
                .unwrap(),
            CloseSessionResponse::Ok
        ));
        // An unknown id is a 404 as before.
        let admin = admin_as(&services, svc()).await;
        assert!(matches!(
            Api.api_close_session(
                admin,
                Path(warpgate_common::UserSessionId(Uuid::new_v4())),
                &Session::default()
            )
            .await
            .unwrap(),
            CloseSessionResponse::NotFound
        ));
        // Not limited: unchanged.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(matches!(
            Api.api_close_session(admin, Path(mixed), &Session::default())
                .await
                .unwrap(),
            CloseSessionResponse::Ok
        ));
    }

    async fn ended(db: &sea_orm::DatabaseConnection, id: UserSessionId) -> bool {
        UserSession::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ended
            .is_some()
    }

    #[tokio::test]
    async fn a_limited_caller_closes_a_target_less_session_of_a_bound_user_only() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let bound = insert_user_with_role(&db, "team-a/dev").await;
        let foreign = insert_user_with_role(&db, "team-b/dev").await;
        let of_bound = insert_session_of(&db, bound.id, &[]).await;
        let of_foreign = insert_session_of(&db, foreign.id, &[]).await;

        let admin = admin_as(&services, svc()).await;
        assert!(matches!(
            Api.api_get_session(admin, Path(of_bound)).await.unwrap(),
            GetSessionResponse::Ok(_)
        ));
        let admin = admin_as(&services, svc()).await;
        assert!(matches!(
            Api.api_close_session(admin, Path(of_bound), &Session::default())
                .await
                .unwrap(),
            CloseSessionResponse::Ok
        ));
        assert!(ended(&db, of_bound).await);

        let admin = admin_as(&services, svc()).await;
        assert!(matches!(
            Api.api_get_session(admin, Path(of_foreign)).await.unwrap(),
            GetSessionResponse::NotFound
        ));
        let admin = admin_as(&services, svc()).await;
        let err = Api
            .api_close_session(admin, Path(of_foreign), &Session::default())
            .await
            .err()
            .expect("a target-less session of a user outside the prefix was closed");
        assert_eq!(err.status(), poem::http::StatusCode::FORBIDDEN);
        assert!(!ended(&db, of_foreign).await);
        // The nil id is no account and binds no one.
        let again = insert_session_of(&db, bound.id, &[]).await;
        let nil = admin_as(&services, user_token_for("svc", UserId(Uuid::nil()))).await;
        assert!(
            Api.api_close_session(nil, Path(again), &Session::default())
                .await
                .is_err()
        );
        assert!(!ended(&db, again).await);
    }

    #[tokio::test]
    async fn close_answers_409_for_a_shared_session_403_for_a_hidden_one_and_404_for_none() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || admin_as(&services, user_token_for("svc", svc_id));
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;
        let shared = insert_session_on(&db, &[own.id, other.id]).await;
        let hidden = insert_session_on(&db, &[other.id]).await;
        let gone = insert_session_on(&db, &[own.id]).await;
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::Ended,
                sea_orm::prelude::Expr::value(time::OffsetDateTime::now_utc()),
            )
            .filter(UserSession::Column::Id.eq(gone))
            .exec(&db)
            .await
            .unwrap();

        let err = Api
            .api_close_session(svc().await, Path(shared), &Session::default())
            .await
            .err()
            .expect("a shared session was closed");
        assert_eq!(err.status(), poem::http::StatusCode::CONFLICT);
        let err = Api
            .api_close_session(svc().await, Path(hidden), &Session::default())
            .await
            .err()
            .expect("a hidden session was closed");
        assert_eq!(err.status(), poem::http::StatusCode::FORBIDDEN);
        for id in [gone, UserSessionId(Uuid::new_v4())] {
            assert!(matches!(
                Api.api_close_session(svc().await, Path(id), &Session::default())
                    .await
                    .unwrap(),
                CloseSessionResponse::NotFound
            ));
        }
        assert!(!ended(&db, shared).await);
        assert!(!ended(&db, hidden).await);
    }

    #[tokio::test]
    async fn closing_a_shared_session_answers_409_with_the_fixed_text() {
        const TEXT: &str = "this session is also open on targets of another instance; only that instance's targets keep it";
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;
        let shared = insert_session_on(&db, &[own.id, other.id]).await;
        let hidden = insert_session_on(&db, &[other.id]).await;
        let closable = insert_session_on(&db, &[own.id]).await;
        let svc = || admin_as(&services, user_token_for("svc", svc_id));

        let err = Api
            .api_close_session(svc().await, Path(shared), &Session::default())
            .await
            .err()
            .expect("a shared session was closed");
        assert_eq!(err.status(), poem::http::StatusCode::CONFLICT);
        assert!(matches!(
            err.downcast_ref::<WarpgateError>(),
            Some(WarpgateError::SessionSharedWithOtherInstance)
        ));
        assert_eq!(err.to_string(), TEXT);
        let response = err.into_response();
        assert_eq!(response.status(), poem::http::StatusCode::CONFLICT);
        assert_eq!(response.into_body().into_string().await.unwrap(), TEXT);

        // No other cause of a 409 in the close route: its other refusals
        // (a hidden session, a missing permission, a database failure) map to
        // other statuses; the only 409 variants are the shared-session one
        // (reached only through the Shared standing) and NameTaken,
        // which the close route never returns.
        let err = Api
            .api_close_session(svc().await, Path(hidden), &Session::default())
            .await
            .err()
            .expect("a hidden session was closed");
        assert_eq!(err.status(), poem::http::StatusCode::FORBIDDEN);
        assert_ne!(err.to_string(), TEXT);
        for error in [
            WarpgateError::TargetNotOwned,
            WarpgateError::NoAdminPermission(AdminPermission::SessionsTerminate),
            WarpgateError::from(sea_orm::DbErr::Custom("x".into())),
        ] {
            assert_ne!(
                poem::error::ResponseError::status(&error),
                poem::http::StatusCode::CONFLICT,
                "{error}"
            );
        }
        assert!(matches!(
            Api.api_close_session(svc().await, Path(closable), &Session::default())
                .await
                .unwrap(),
            CloseSessionResponse::Ok
        ));
    }
}
