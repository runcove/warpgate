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
use super::common::{limited_caller_user_id, require_session_on_own_targets};
use super::sessions_list::{own_target_sessions, user_session_snapshots};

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
        if let Some(caller) = limited_caller_user_id(&admin).await {
            q = q.filter(own_target_sessions(caller));
        }
        let Some(session) = q.one(db).await? else {
            return Ok(GetSessionResponse::NotFound);
        };
        let Some(snapshot) = user_session_snapshots(db, vec![session])
            .await?
            .into_iter()
            .next()
        else {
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
        if session.is_none_or(|session| session.ended.is_some()) {
            return Ok(CloseSessionResponse::NotFound);
        }
        require_session_on_own_targets(&admin, "close session", id.0).await?;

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
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_session_on, insert_ssh_target, services, setup_db, user_token_for,
    };

    #[tokio::test]
    async fn a_limited_caller_sees_and_closes_only_sessions_on_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = Uuid::new_v4();
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(Uuid::new_v4())).await;
        let on_own = insert_session_on(&db, &[own.id]).await;
        let on_other = insert_session_on(&db, &[other.id]).await;
        let mixed = insert_session_on(&db, &[own.id, other.id]).await;
        let on_none = insert_session_on(&db, &[]).await;
        let svc = || user_token_for("svc", svc_id);

        // Detail: only a session whose every target is an own one is visible,
        // so another account's session, or its targets, never show.
        for (id, visible) in [
            (on_own, true),
            (on_other, false),
            (mixed, false),
            (on_none, false),
        ] {
            let admin = admin_as(&services, svc()).await;
            let got = Api.api_get_session(admin, Path(id)).await.unwrap();
            assert_eq!(matches!(got, GetSessionResponse::Ok(_)), visible, "{id:?}");
            let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
            let got = Api.api_get_session(admin, Path(id)).await.unwrap();
            assert!(matches!(got, GetSessionResponse::Ok(_)), "{id:?}");
        }

        // Close: refused unless every target session is on an own target.
        for id in [on_other, mixed, on_none] {
            let admin = admin_as(&services, svc()).await;
            let err = Api
                .api_close_session(admin, Path(id), &Session::default())
                .await
                .err()
                .unwrap_or_else(|| panic!("{id:?} was closed"));
            assert_eq!(err.status(), poem::http::StatusCode::FORBIDDEN, "{id:?}");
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
}
