use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, SqlErr,
};
use tracing::info;
use uuid::Uuid;
use warpgate_common::{GlobalParams, Secret, UserId, UserPasswordCredential, WarpgateError};
use warpgate_core::Services;
use warpgate_core::login_protection::LoginProtectionService;
use warpgate_db_entities::{
    AdminRole, Parameters, PasswordCredential, Role, User, UserAdminRoleAssignment,
    UserRoleAssignment,
};

use crate::config::load_config;

pub async fn command(
    params: &GlobalParams,
    username: &str,
    password: &Secret<String>,
    role: Option<&String>,
) -> anyhow::Result<bool> {
    let config = load_config(params, true)?;
    let services = Services::new(config.clone(), None, params.clone()).await?;

    create_user(&services.db, username, password, role).await
}

async fn create_user(
    db: &DatabaseConnection,
    username: &str,
    password: &Secret<String>,
    role: Option<&String>,
) -> anyhow::Result<bool> {
    let parameters = Parameters::Entity::get(db).await?;

    let mut existing_users = User::Entity::find_by_username(db, username).await?;
    if existing_users.len() > 1 {
        anyhow::bail!(
            "Several users are called {username}, in different case; rename all but one of them first"
        );
    }
    let existing_user = existing_users.pop();

    let (db_user, created) = if let Some(x) = existing_user {
        info!("User {username} already exists, leaving its credentials untouched");
        (x, false)
    } else {
        let values = User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.to_owned()),
            description: Set("".into()),
            credential_policy: Set(serde_json::to_value(
                parameters.default_credential_policy()?,
            )?),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            creator_user_id: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        };
        match LoginProtectionService::insert_new_user(db, values).await {
            Ok(user) => {
                PasswordCredential::ActiveModel {
                    user_id: Set(user.id),
                    id: Set(Uuid::new_v4()),
                    ..UserPasswordCredential::from_password(password).into()
                }
                .insert(db)
                .await?;
                (user, true)
            }
            // Another node raced, realistically during DB bootstrap in cluster
            Err(err) if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
                let user = User::Entity::resolve_username(db, username)
                    .await?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "The database takes {username} for the username of another user, for example one that differs only in accents; choose another username"
                        )
                    })?;
                info!("User {username} was just created elsewhere");
                (user, false)
            }
            Err(err) => return Err(WarpgateError::from(err).into()),
        }
    };

    Role::Entity::grant_default_roles(db, db_user.id).await?;

    if let Some(role_name) = role {
        // try regular role first
        if let Some(db_role) = Role::Entity::find()
            .filter(Role::Column::Name.eq(role_name.clone()))
            .one(db)
            .await?
        {
            UserRoleAssignment::Entity::idempotent_grant(db, db_user.id, db_role.id, None).await?;
        }

        // admin role
        if let Some(db_admin) = AdminRole::Entity::find()
            .filter(AdminRole::Column::Name.eq(role_name.clone()))
            .one(db)
            .await?
            && UserAdminRoleAssignment::Entity::find()
                .filter(UserAdminRoleAssignment::Column::UserId.eq(db_user.id))
                .filter(UserAdminRoleAssignment::Column::AdminRoleId.eq(db_admin.id))
                .all(db)
                .await?
                .is_empty()
        {
            let values = UserAdminRoleAssignment::ActiveModel {
                user_id: Set(db_user.id),
                admin_role_id: Set(db_admin.id),
            };
            values.insert(db).await.map_err(WarpgateError::from)?;
        }
    }

    Ok(created)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use warpgate_common::{WarpgateConfig, WarpgateConfigStore};
    use warpgate_core::consts::BUILTIN_ADMIN_ROLE_NAME;
    use warpgate_core::db::connect_to_db_and_migrate;
    use warpgate_db_entities::FailedLoginAttempt;

    use super::*;

    /// A username of several users is refused; a new username still gets an
    /// administrator, which is the way back in when those users were the only
    /// ones.
    #[tokio::test]
    async fn a_username_of_several_users_is_refused_and_a_new_one_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let params = GlobalParams::new(dir.path().join("warpgate.yaml"), false).unwrap();
        let config = WarpgateConfig {
            store: WarpgateConfigStore::default(),
        };
        let db = connect_to_db_and_migrate(&config, &params).await.unwrap();
        let password = Secret::new("a password".to_owned());
        let admin_role = BUILTIN_ADMIN_ROLE_NAME.to_string();

        let create = |name: &'static str| create_user(&db, name, &password, Some(&admin_role));
        assert!(create("Émile").await.unwrap());
        assert!(!create("émile").await.unwrap(), "the user exists");

        let mut second = User::Entity::find_by_username(&db, "Émile")
            .await
            .unwrap()
            .remove(0);
        second.id = UserId(Uuid::new_v4());
        second.username = "émile".into();
        sea_orm::IntoActiveModel::into_active_model(second)
            .reset_all()
            .insert(&db)
            .await
            .unwrap();
        assert!(create("émile").await.is_err());

        // What was counted under a name before does not meet its new user.
        FailedLoginAttempt::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set("rescue".into()),
            remote_ip: Set("192.0.2.1".into()),
            protocol: Set("HTTP".into()),
            credential_type: Set("password".into()),
            timestamp: Set(time::OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();
        assert!(create("rescue").await.unwrap());
        assert!(
            FailedLoginAttempt::Entity::find()
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
        let rescue = User::Entity::resolve_username(&db, "rescue")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            UserAdminRoleAssignment::Entity::find()
                .filter(UserAdminRoleAssignment::Column::UserId.eq(rescue.id))
                .all(&db)
                .await
                .unwrap()
                .len(),
            1
        );
    }
}
