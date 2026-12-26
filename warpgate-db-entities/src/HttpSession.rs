use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use warpgate_common::UserSessionId;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "http_sessions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub expires: Option<OffsetDateTime>,
    #[sea_orm(column_type = "Text")]
    pub data: String,
    pub updated: OffsetDateTime,
    /// owning Warpgate session, None until a session is registered
    pub user_session_id: Option<UserSessionId>,
    pub sso_provider: Option<String>,
    pub sso_subject: Option<String>,
    pub sso_sid: Option<String>,
    /// When the browser session signed in, mirrored from the `data` JSON
    /// ([`SIGNED_IN_AT_DATA_KEY`]) so the expiry sweep can select by it.
    /// `None` for a session that has not signed in.
    pub signed_in_at: Option<OffsetDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

/// Key under which the stored `data` JSON carries the Warpgate user session
/// id. The canonical home of the key: the HTTP session middleware reads and
/// writes it, and the m00081 backfill mirrors it into `user_session_id`.
pub const SESSION_ID_DATA_KEY: &str = "session_id";

/// Key under which the stored `data` JSON carries when the browser session
/// signed in, as Unix seconds. A session ends a fixed time after it
/// (`http.session_lifetime`), however it is used meanwhile.
pub const SIGNED_IN_AT_DATA_KEY: &str = "signed_in_at";

/// Length of the mirrored `sso_*` columns.
pub const SSO_COLUMN_MAX_LENGTH: usize = 255;
