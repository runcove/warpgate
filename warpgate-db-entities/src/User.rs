use std::str::FromStr;

use ipnet::IpNet;
use poem_openapi::Object;
use sea_orm::entity::prelude::*;
use sea_orm::{QueryOrder, QuerySelect, Set};
use serde::Serialize;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{ProviderId, User, UserDetails, UserId, WarpgateError};

use crate::{
    CertificateCredential, OtpCredential, PasswordCredential, PublicKeyCredential, Role,
    SsoCredential,
};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "users")]
#[oai(rename = "User")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: UserId,
    #[sea_orm(unique)]
    pub username: String,
    pub credential_policy: serde_json::Value,
    #[sea_orm(column_type = "Text")]
    pub description: String,
    pub rate_limit_bytes_per_second: Option<i64>,
    pub ldap_server_id: Option<Uuid>,
    #[sea_orm(column_type = "Text", nullable)]
    pub ldap_object_uuid: Option<Uuid>,
    #[sea_orm(column_type = "Text", nullable)]
    pub allowed_ip_ranges: serde_json::Value,
    pub provider: Option<ProviderId>,
    /// The user that created this account through the admin API, by id.
    /// Not part of any API payload.
    #[serde(skip)]
    #[oai(skip)]
    pub creator_user_id: Option<UserId>,
}

impl Related<super::Role::Entity> for Entity {
    fn to() -> RelationDef {
        super::UserRoleAssignment::Relation::Role.def()
    }

    fn via() -> Option<RelationDef> {
        Some(
            super::UserRoleAssignment::Relation::User
                .def()
                .rev()
                .on_condition(|_user, assignment| {
                    super::UserRoleAssignment::Entity::active_condition(assignment)
                }),
        )
    }
}

impl Related<super::AdminRole::Entity> for Entity {
    fn to() -> RelationDef {
        super::UserAdminRoleAssignment::Relation::AdminRole.def()
    }

    fn via() -> Option<RelationDef> {
        Some(super::UserAdminRoleAssignment::Relation::User.def().rev())
    }
}

impl Related<super::OtpCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::OtpCredentials.def()
    }
}

impl Related<super::PasswordCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::PasswordCredentials.def()
    }
}

impl Related<super::PublicKeyCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::PublicKeyCredentials.def()
    }
}

impl Related<super::CertificateCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::CertificateCredentials.def()
    }
}

impl Related<super::SsoCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::SsoCredentials.def()
    }
}

impl Related<super::ApiToken::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiTokens.def()
    }
}

#[derive(Copy, Clone, Debug, EnumIter)]
#[allow(clippy::enum_variant_names)]
pub enum Relation {
    OtpCredentials,
    PasswordCredentials,
    PublicKeyCredentials,
    CertificateCredentials,
    SsoCredentials,
    ApiTokens,
    AdminRoles,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::OtpCredentials => Entity::has_many(super::OtpCredential::Entity)
                .from(Column::Id)
                .to(super::OtpCredential::Column::UserId)
                .into(),
            Self::PasswordCredentials => Entity::has_many(super::PasswordCredential::Entity)
                .from(Column::Id)
                .to(super::PasswordCredential::Column::UserId)
                .into(),
            Self::PublicKeyCredentials => Entity::has_many(super::PublicKeyCredential::Entity)
                .from(Column::Id)
                .to(super::PublicKeyCredential::Column::UserId)
                .into(),
            Self::CertificateCredentials => Entity::has_many(super::CertificateCredential::Entity)
                .from(Column::Id)
                .to(super::CertificateCredential::Column::UserId)
                .into(),
            Self::SsoCredentials => Entity::has_many(super::SsoCredential::Entity)
                .from(Column::Id)
                .to(super::SsoCredential::Column::UserId)
                .into(),
            Self::ApiTokens => Entity::has_many(super::ApiToken::Entity)
                .from(Column::Id)
                .to(super::ApiToken::Column::UserId)
                .into(),
            Self::AdminRoles => Entity::has_many(super::UserAdminRoleAssignment::Entity)
                .from(Column::Id)
                .to(super::UserAdminRoleAssignment::Column::UserId)
                .into(),
        }
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl Entity {
    /// Every account `username` fits, whatever the case of its letters
    /// ([`username_eq_ci`]).
    pub async fn find_by_username<C: ConnectionTrait>(
        db: &C,
        username: &str,
    ) -> Result<Vec<Model>, DbErr> {
        let ids: Vec<UserId> = Self::find()
            .select_only()
            .column(Column::Id)
            .column(Column::Username)
            .into_tuple::<(UserId, String)>()
            .all(db)
            .await?
            .into_iter()
            .filter(|(_, name)| username_eq_ci(name, username))
            .map(|(id, _)| id)
            .collect();
        if ids.is_empty() {
            return Ok(vec![]);
        }
        Self::find()
            .filter(Column::Id.is_in(ids))
            .order_by_asc(Column::Username)
            .all(db)
            .await
    }

    /// The one account `username` stands for. When several accounts fit it,
    /// none is chosen, not even one spelled exactly so: the result is `None`,
    /// as for a name nobody has, and the log says why.
    pub async fn resolve_username<C: ConnectionTrait>(
        db: &C,
        username: &str,
    ) -> Result<Option<Model>, DbErr> {
        let mut found = Self::find_by_username(db, username).await?;
        if found.len() > 1 {
            let accounts: Vec<_> = found.iter().map(|user| &user.username).collect();
            warn!(
                %username,
                ?accounts,
                "Username refused: it fits several accounts, which differ only in upper and lower case. Rename all but one of them"
            );
            return Ok(None);
        }
        Ok(found.pop())
    }

    /// Whether an account already uses this username, in any case.
    /// `excluding` skips one account so a rename can keep, or re-case, its own
    /// name. A name the database's own unique index would refuse counts too.
    pub async fn username_taken<C: ConnectionTrait>(
        db: &C,
        username: &str,
        excluding: Option<UserId>,
    ) -> Result<bool, DbErr> {
        let equal_in_db = Self::find()
            .filter(Column::Username.eq(username))
            .all(db)
            .await?;
        Ok(Self::find_by_username(db, username)
            .await?
            .iter()
            .chain(&equal_in_db)
            .any(|user| Some(user.id) != excluding))
    }
}

/// Locks a user row until `transaction` completes, as the user's own edit does
/// by writing it. A change that records a follow-up for the user (a delete)
/// takes this first, before any statement that reads: a plain read fixes the
/// transaction's snapshot on MySQL (REPEATABLE READ), and a snapshot taken
/// before the wait for another change's lock on the row would not see that
/// change's records once the wait ends.
///
/// The no-op update is deliberate, as in [`super::Ticket::lock_for_update`]:
/// PostgreSQL/MySQL take a row lock, while SQLite takes the transaction's
/// write lock. A row that is gone is not an error here.
pub async fn lock_for_update<C: ConnectionTrait>(
    transaction: &C,
    id: UserId,
) -> Result<(), WarpgateError> {
    Entity::update_many()
        .col_expr(Column::Username, Expr::col(Column::Username))
        .filter(Column::Id.eq(id))
        .exec(transaction)
        .await?;
    Ok(())
}

/// Parse a user's allowed source ranges.
///
/// The column is read on every login of the user (and for everyone through `list_users`), so an
/// entry that does not parse fails their authentication. Every writer has to validate through this
/// before storing.
pub fn parse_allowed_ip_ranges(ranges: Vec<String>) -> Result<Vec<IpNet>, WarpgateError> {
    ranges
        .into_iter()
        .map(|x| IpNet::from_str(&x).map_err(|_| WarpgateError::InvalidNetworkAddress(x)))
        .collect()
}

impl TryFrom<Model> for User {
    type Error = WarpgateError;

    fn try_from(model: Model) -> Result<Self, WarpgateError> {
        let allowed_ip_ranges = if model.allowed_ip_ranges.is_null() {
            None
        } else {
            let ranges: Vec<String> = serde_json::from_value(model.allowed_ip_ranges)?;
            Some(parse_allowed_ip_ranges(ranges)?)
        };

        Ok(Self {
            id: model.id,
            username: model.username,
            credential_policy: serde_json::from_value(model.credential_policy)?,
            description: model.description,
            rate_limit_bytes_per_second: model.rate_limit_bytes_per_second,
            ldap_server_id: model.ldap_server_id,
            allowed_ip_ranges: allowed_ip_ranges
                .map(|ranges| ranges.into_iter().map(Into::into).collect()),
        })
    }
}

impl Model {
    pub async fn load_details(self, db: &DatabaseConnection) -> Result<UserDetails, WarpgateError> {
        let roles: Vec<String> = self
            .find_related(Role::Entity)
            .all(db)
            .await?
            .into_iter()
            .map(Into::<warpgate_common::Role>::into)
            .map(|x| x.name)
            .collect();

        let mut credentials = vec![];
        credentials.extend(
            self.find_related(OtpCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );
        credentials.extend(
            self.find_related(PasswordCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );
        credentials.extend(
            self.find_related(SsoCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );
        credentials.extend(
            self.find_related(PublicKeyCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );
        credentials.extend(
            self.find_related(CertificateCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );

        Ok(warpgate_common::UserDetails {
            inner: self.try_into()?,
            roles,
            credentials,
        })
    }

    pub async fn require_otp_in_policy(self, db: &DatabaseConnection) -> Result<(), WarpgateError> {
        let details = self.load_details(db).await?;
        let credential_policy = details
            .inner
            .credential_policy
            .unwrap_or_default()
            .upgrade_to_otp(&details.credentials);
        ActiveModel {
            id: Set(details.inner.id),
            credential_policy: Set(serde_json::to_value(Some(credential_policy))?),
            ..Default::default()
        }
        .update(db)
        .await?;
        Ok(())
    }
}
