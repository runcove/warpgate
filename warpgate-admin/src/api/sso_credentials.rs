use std::collections::HashSet;

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, ModelTrait, QueryFilter, Set,
};
use uuid::Uuid;
use warpgate_common::{AdminPermission, UserId, UserSsoCredential, WarpgateError};
use warpgate_core::logging::CredentialChange;
use warpgate_db_entities::{SsoCredential, User, begin_write};

use super::common::{
    audit_credential, caller_prefix, is_unique_violation, require_may_read_credentials,
};
use super::{AdminContext, guard_user_mutation};

#[derive(Object)]
struct ExistingSsoCredential {
    id: Uuid,
    provider: Option<String>,
    email: Option<String>,
    subject: Option<String>,
}

#[derive(Object)]
struct NewSsoCredential {
    provider: Option<String>,
    #[oai(validator(min_length = 1, max_length = 255))]
    email: Option<String>,
    #[oai(validator(min_length = 1, max_length = 255))]
    subject: Option<String>,
}

impl From<SsoCredential::Model> for ExistingSsoCredential {
    fn from(credential: SsoCredential::Model) -> Self {
        Self {
            id: credential.id,
            email: credential.email,
            provider: credential.provider,
            subject: credential.subject,
        }
    }
}

impl From<&NewSsoCredential> for UserSsoCredential {
    fn from(credential: &NewSsoCredential) -> Self {
        Self {
            email: credential.email.clone(),
            provider: credential.provider.clone(),
            subject: credential.subject.clone(),
        }
    }
}

#[derive(ApiResponse)]
enum GetSsoCredentialsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<ExistingSsoCredential>>),
}

#[derive(ApiResponse)]
enum CreateSsoCredentialResponse {
    #[oai(status = 201)]
    Created(Json<ExistingSsoCredential>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum UpdateSsoCredentialResponse {
    #[oai(status = 200)]
    Updated(Json<ExistingSsoCredential>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

const SUBJECT_TAKEN: &str = "Another SSO credential has this subject at this provider";
const NOTHING_TO_MATCH: &str = "An SSO credential needs an e-mail or a subject";

/// Why `new` cannot be stored for `user_id`: a sign-in by e-mail would match it
/// together with another user's credential, and so sign in neither. `current`
/// is the row `new` replaces; users who share an e-mail with that already are
/// no reason, so that a shared one can still be edited.
///
/// The read and the write belong in one transaction. On SQLite that settles it;
/// on PostgreSQL and MySQL two requests at the same moment do not see each
/// other's row, and both can be stored.
async fn email_refusal(
    db: &impl ConnectionTrait,
    user_id: UserId,
    new: &UserSsoCredential,
    current: Option<SsoCredential::Model>,
    settings: &EmailRuleSettings,
) -> Result<Option<String>, WarpgateError> {
    let by_subject = &settings.by_subject;
    let mut others =
        SsoCredential::Entity::others_sharing_email(db, user_id, new, by_subject).await?;
    if let Some(current) = current.filter(|_| !others.is_empty()) {
        let already =
            SsoCredential::Entity::others_sharing_email(db, user_id, &current.into(), by_subject)
                .await?;
        others.retain(|other| !already.contains(other));
    }
    let Some(other) = others.into_iter().next() else {
        return Ok(None);
    };
    let holder = if settings.caller_limited {
        None
    } else {
        User::Entity::find_by_id(other).one(db).await?
    };
    let holder = holder.map_or_else(
        || "Another user".to_owned(),
        |user| format!("The user {}", user.username),
    );
    Ok(Some(format!(
        "{holder} already has an SSO credential with this e-mail. An e-mail that several users have signs in none of them: remove it there first, or enter another one"
    )))
}

/// What [`email_refusal`] needs from the settings.
struct EmailRuleSettings {
    /// The providers that match by subject
    by_subject: HashSet<String>,
    /// The caller is limited by `http.access_role_name_prefixes`
    caller_limited: bool,
}

impl EmailRuleSettings {
    /// Takes the settings' lock, so call it before a write transaction starts:
    /// whoever holds that lock may be waiting to write
    async fn read(admin: &AdminContext) -> Self {
        let caller_limited = caller_prefix(admin).await.is_some();
        let config = admin.services().config.lock().await;
        let by_subject = config
            .store
            .sso_providers
            .iter()
            .filter(|provider| provider.matches_by_subject())
            .map(|provider| provider.name.clone())
            .collect();
        Self {
            by_subject,
            caller_limited,
        }
    }
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(
        path = "/users/:user_id/credentials/sso",
        method = "get",
        operation_id = "get_sso_credentials"
    )]
    async fn api_get_all(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
    ) -> Result<GetSsoCredentialsResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        require_may_read_credentials(&admin, *user_id).await?;

        let db = &admin.services().db;

        let objects = SsoCredential::Entity::find()
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .all(db)
            .await?;

        Ok(GetSsoCredentialsResponse::Ok(Json(
            objects.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/users/:user_id/credentials/sso",
        method = "post",
        operation_id = "create_sso_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_create(
        &self,
        admin: AdminContext,
        body: Json<NewSsoCredential>,
        user_id: Path<UserId>,
    ) -> Result<CreateSsoCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        if body.email.is_none() && body.subject.is_none() {
            return Ok(CreateSsoCredentialResponse::BadRequest(Json(
                NOTHING_TO_MATCH.into(),
            )));
        }

        let credential = UserSsoCredential::from(&*body);
        let settings = EmailRuleSettings::read(&admin).await;
        let txn = begin_write(&admin.services().db).await?;

        let Some(user) = User::Entity::find_by_id(*user_id).one(&txn).await? else {
            return Ok(CreateSsoCredentialResponse::NotFound);
        };
        if let Some(reason) = email_refusal(&txn, *user_id, &credential, None, &settings).await? {
            return Ok(CreateSsoCredentialResponse::Conflict(Json(reason)));
        }

        let object = match (SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(*user_id),
            ..SsoCredential::ActiveModel::from(credential)
        })
        .insert(&txn)
        .await
        {
            Ok(object) => object,
            Err(e) if is_unique_violation(&e) => {
                return Ok(CreateSsoCredentialResponse::Conflict(Json(
                    SUBJECT_TAKEN.into(),
                )));
            }
            Err(e) => return Err(e.into()),
        };
        txn.commit().await?;

        audit_credential(
            &admin,
            CredentialChange::Created,
            "sso",
            Some(object.label()),
            &user,
        );

        Ok(CreateSsoCredentialResponse::Created(Json(object.into())))
    }
}

#[derive(ApiResponse)]
enum DeleteCredentialResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(
        path = "/users/:user_id/credentials/sso/:id",
        method = "put",
        operation_id = "update_sso_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_update(
        &self,
        admin: AdminContext,
        body: Json<NewSsoCredential>,
        user_id: Path<UserId>,
        id: Path<Uuid>,
    ) -> Result<UpdateSsoCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        if body.email.is_none() && body.subject.is_none() {
            return Ok(UpdateSsoCredentialResponse::BadRequest(Json(
                NOTHING_TO_MATCH.into(),
            )));
        }

        let credential = UserSsoCredential::from(&*body);
        let settings = EmailRuleSettings::read(&admin).await;
        let txn = begin_write(&admin.services().db).await?;

        let Some(user) = User::Entity::find_by_id(*user_id).one(&txn).await? else {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        };
        let Some(current) = SsoCredential::Entity::find_by_id(id.0)
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .one(&txn)
            .await?
        else {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        };
        if let Some(reason) =
            email_refusal(&txn, *user_id, &credential, Some(current), &settings).await?
        {
            return Ok(UpdateSsoCredentialResponse::Conflict(Json(reason)));
        }

        let updated = match SsoCredential::Entity::update_many()
            .set(SsoCredential::ActiveModel::from(credential))
            .filter(SsoCredential::Column::Id.eq(id.0))
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .exec(&txn)
            .await
        {
            Ok(updated) => updated,
            Err(e) if is_unique_violation(&e) => {
                return Ok(UpdateSsoCredentialResponse::Conflict(Json(
                    SUBJECT_TAKEN.into(),
                )));
            }
            Err(e) => return Err(e.into()),
        };

        if updated.rows_affected == 0 {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        }
        let Some(model) = SsoCredential::Entity::find_by_id(id.0).one(&txn).await? else {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        };
        txn.commit().await?;

        audit_credential(
            &admin,
            CredentialChange::Updated,
            "sso",
            Some(model.label()),
            &user,
        );

        Ok(UpdateSsoCredentialResponse::Updated(Json(model.into())))
    }

    #[oai(
        path = "/users/:user_id/credentials/sso/:id",
        method = "delete",
        operation_id = "delete_sso_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_delete(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
        id: Path<Uuid>,
    ) -> Result<DeleteCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(role) = SsoCredential::Entity::find_by_id(id.0)
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .one(db)
            .await?
        else {
            return Ok(DeleteCredentialResponse::NotFound);
        };

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(DeleteCredentialResponse::NotFound);
        };

        let credential_name = role.label().to_owned();

        role.delete(db).await?;

        audit_credential(
            &admin,
            CredentialChange::Deleted,
            "sso",
            Some(&credential_name),
            &user,
        );

        Ok(DeleteCredentialResponse::Deleted)
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::DatabaseConnection;
    use warpgate_core::Services;

    use super::*;
    use crate::api::test_support::{admin_as, insert_user, services, setup_db, user_token};

    /// `idp` and `other` match by e-mail, `sub-idp` by subject. The caller
    /// `svc` is limited to a role-name prefix.
    async fn node(db: &DatabaseConnection) -> Services {
        let services = services(db, &[("svc", "team-a/")]).await;
        let provider = |name: &str, match_by: &str| {
            serde_json::json!({
                "name": name,
                "match_by": match_by,
                "provider": {
                    "type": "custom",
                    "client_id": "id",
                    "client_secret": "secret",
                    "issuer_url": "https://idp.example.test",
                    "scopes": ["openid"],
                },
            })
        };
        services.config.lock().await.store.sso_providers =
            serde_json::from_value(serde_json::json!([
                provider("idp", "email"),
                provider("other", "email"),
                provider("sub-idp", "subject"),
            ]))
            .unwrap();
        services
    }

    fn body(
        provider: Option<&str>,
        email: Option<&str>,
        subject: Option<&str>,
    ) -> Json<NewSsoCredential> {
        Json(NewSsoCredential {
            provider: provider.map(str::to_owned),
            email: email.map(str::to_owned),
            subject: subject.map(str::to_owned),
        })
    }

    /// The new credential's id, or the text of the 409.
    async fn create(
        services: &Services,
        caller: &str,
        user: UserId,
        body: Json<NewSsoCredential>,
    ) -> Result<Uuid, String> {
        let admin = admin_as(services, user_token(caller)).await;
        match ListApi.api_create(admin, body, Path(user)).await.unwrap() {
            CreateSsoCredentialResponse::Created(Json(created)) => Ok(created.id),
            CreateSsoCredentialResponse::Conflict(Json(text)) => Err(text),
            _ => panic!("neither created nor in conflict"),
        }
    }

    async fn update(
        services: &Services,
        user: UserId,
        id: Uuid,
        body: Json<NewSsoCredential>,
    ) -> Result<(), String> {
        let admin = admin_as(services, user_token("root")).await;
        match DetailApi
            .api_update(admin, body, Path(user), Path(id))
            .await
            .unwrap()
        {
            UpdateSsoCredentialResponse::Updated(_) => Ok(()),
            UpdateSsoCredentialResponse::Conflict(Json(text)) => Err(text),
            _ => panic!("neither updated nor in conflict"),
        }
    }

    async fn stored(db: &DatabaseConnection, user: UserId) -> Vec<SsoCredential::Model> {
        SsoCredential::Entity::find()
            .filter(SsoCredential::Column::UserId.eq(user))
            .all(db)
            .await
            .unwrap()
    }

    /// Puts a row in the table as a database from before the rule has it.
    async fn insert(
        db: &DatabaseConnection,
        user: UserId,
        provider: Option<&str>,
        email: &str,
    ) -> Uuid {
        let id = Uuid::new_v4();
        SsoCredential::ActiveModel {
            id: Set(id),
            user_id: Set(user),
            ..SsoCredential::ActiveModel::from(UserSsoCredential {
                provider: provider.map(str::to_owned),
                email: Some(email.to_owned()),
                subject: None,
            })
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn an_e_mail_of_another_user_is_refused_where_one_sign_in_fits_both() {
        const EMAIL: &str = "alice@example.test";
        for (held, entered, email, refused) in [
            (Some("idp"), Some("idp"), "Alice@Example.test", true),
            (Some("idp"), None, EMAIL, true),
            (None, Some("idp"), EMAIL, true),
            (None, None, EMAIL, true),
            // Compared as a sign-in compares them
            (Some("idp"), Some("other"), EMAIL, false),
            (Some("idp"), Some("IdP"), EMAIL, false),
            (Some("idp"), Some("idp"), "alic\u{e9}@example.test", false),
            (Some("idp"), Some("idp"), "alice@example.test ", false),
            // The e-mail plays no part at a provider that matches by subject
            (Some("sub-idp"), Some("sub-idp"), EMAIL, false),
            (Some("sub-idp"), None, EMAIL, false),
            (None, Some("sub-idp"), EMAIL, false),
        ] {
            let db = setup_db().await;
            let services = node(&db).await;
            let alice = insert_user(&db, "alice").await.id;
            let bob = insert_user(&db, "bob").await.id;
            insert(&db, alice, held, EMAIL).await;

            let case = format!("{held:?} held, {entered:?} {email:?} entered");
            let created = create(&services, "root", bob, body(entered, Some(email), None)).await;
            assert_eq!(created.is_err(), refused, "{case}");
            assert_eq!(stored(&db, bob).await.is_empty(), refused, "{case}");

            let id = insert(&db, bob, Some("idp"), "bob@example.test").await;
            let updated = update(&services, bob, id, body(entered, Some(email), None)).await;
            assert_eq!(updated.is_err(), refused, "{case}, changed");
            let row = SsoCredential::Entity::find_by_id(id).one(&db).await;
            let kept = row.unwrap().unwrap().email.as_deref() == Some("bob@example.test");
            assert_eq!(kept, refused, "{case}, changed");
        }
    }

    #[tokio::test]
    async fn one_user_may_have_an_e_mail_twice() {
        let db = setup_db().await;
        let services = node(&db).await;
        let alice = insert_user(&db, "alice").await.id;
        for provider in [Some("idp"), Some("idp"), None] {
            create(
                &services,
                "root",
                alice,
                body(provider, Some("alice@example.test"), None),
            )
            .await
            .unwrap();
        }
        assert_eq!(stored(&db, alice).await.len(), 3);
    }

    #[tokio::test]
    async fn an_e_mail_shared_already_does_not_stop_an_edit() {
        let db = setup_db().await;
        let services = node(&db).await;
        let [alice, bob, carol] = [
            insert_user(&db, "alice").await.id,
            insert_user(&db, "bob").await.id,
            insert_user(&db, "carol").await.id,
        ];
        insert(&db, alice, Some("idp"), "one@example.test").await;
        insert(&db, carol, Some("other"), "one@example.test").await;
        let id = insert(&db, bob, Some("idp"), "one@example.test").await;
        let edit = async |provider, email, subject| {
            update(&services, bob, id, body(provider, email, subject)).await
        };

        edit(Some("idp"), Some("one@example.test"), Some("sub-bob"))
            .await
            .unwrap();
        edit(Some("idp"), Some("One@example.test"), Some("sub-bob"))
            .await
            .unwrap();
        // This would share it with a third user too
        edit(None, Some("one@example.test"), None)
            .await
            .unwrap_err();
        edit(Some("idp"), Some("bob@example.test"), None)
            .await
            .unwrap();
        // Given up, it is another user's
        edit(Some("idp"), Some("one@example.test"), None)
            .await
            .unwrap_err();
    }

    #[tokio::test]
    async fn the_refusal_names_the_other_user_only_to_an_unlimited_caller() {
        let db = setup_db().await;
        let services = node(&db).await;
        let holder = insert_user(&db, "holder-of-it").await.id;
        let bob = insert_user(&db, "bob").await.id;
        insert(&db, holder, Some("idp"), "one@example.test").await;
        let entered = || body(Some("idp"), Some("one@example.test"), None);

        let text = create(&services, "root", bob, entered()).await.unwrap_err();
        assert!(
            text.starts_with("The user holder-of-it already has"),
            "{text}"
        );
        let text = create(&services, "svc", bob, entered()).await.unwrap_err();
        assert!(text.starts_with("Another user already has"), "{text}");
    }
}
