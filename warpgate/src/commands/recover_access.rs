use anyhow::Result;
use dialoguer::theme::ColorfulTheme;
use sea_orm::{ActiveModelTrait, EntityTrait, QueryOrder, Set};
use tracing::info;
use uuid::Uuid;
use warpgate_common::auth::CredentialKind;
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{GlobalParams, Secret, User as UserConfig, UserPasswordCredential};
use warpgate_core::Services;
use warpgate_core::consts::BUILTIN_ADMIN_ROLE_NAME;
use warpgate_db_entities::{PasswordCredential, User};

use crate::commands::common::assert_interactive_terminal;
use crate::config::load_config;

/// Signing in under a username that fits several users is refused, so a new
/// password would not give access. Says what does.
fn refuse_shared_username(usernames: &[String], username: &str) -> Result<()> {
    let sharing = usernames
        .iter()
        .filter(|x| username_eq_ci(x, username))
        .map(String::as_str)
        .collect::<Vec<_>>();
    if sharing.len() > 1 {
        anyhow::bail!(
            "These users have the same username in different case, so none of them can sign in with it: {}. \
             Rename all but one of them, in the admin UI or with the admin API token (`run --enable-admin-token`). \
             If no administrator can sign in, create another one first: `create-user <new username> --role {BUILTIN_ADMIN_ROLE_NAME}`",
            sharing.join(", ")
        );
    }
    Ok(())
}

pub async fn command(params: &GlobalParams, username: Option<&String>) -> Result<()> {
    assert_interactive_terminal();

    let config = load_config(params, true)?;
    let services = Services::new(config.clone(), None, params.clone()).await?;
    let keys_path = config.store.ssh.keys_path(params);
    warpgate_protocol_ssh::ensure_host_keys(&services.db, &keys_path).await?;
    warpgate_protocol_ssh::ensure_client_keys(&services.db, &keys_path).await?;

    let theme = ColorfulTheme::default();
    let db = &services.db;

    let users = User::Entity::find()
        .order_by_asc(User::Column::Username)
        .all(db)
        .await?;

    let users: Result<Vec<UserConfig>, _> = users
        .into_iter()
        .map(std::convert::TryInto::try_into)
        .collect();
    let mut users = users?;
    let usernames = users.iter().map(|x| x.username.clone()).collect::<Vec<_>>();

    let user = match username {
        Some(username) => users
            .iter_mut()
            .find(|x| username_eq_ci(&x.username, username))
            .ok_or_else(|| anyhow::anyhow!("User not found"))?,
        None =>
        {
            #[allow(clippy::indexing_slicing)]
            &mut users[dialoguer::Select::with_theme(&theme)
                .with_prompt("Select a user to recover access for")
                .items(&usernames)
                .default(0)
                .interact()?]
        }
    };

    refuse_shared_username(&usernames, &user.username)?;

    let password = Secret::new(
        dialoguer::Password::with_theme(&theme)
            .with_prompt(format!("New password for {}", user.username))
            .interact()?,
    );

    if !dialoguer::Confirm::with_theme(&theme)
            .default(true)
            .with_prompt("This tool will add a new password for the user and set their HTTP auth policy to only require a password. Continue?")
            .interact()? {
                std::process::exit(0);
            }

    PasswordCredential::ActiveModel {
        user_id: Set(user.id),
        id: Set(Uuid::new_v4()),
        ..UserPasswordCredential::from_password(&password).into()
    }
    .insert(db)
    .await?;

    user.credential_policy
        .get_or_insert_with(Default::default)
        .http = Some(vec![CredentialKind::Password]);

    User::ActiveModel {
        id: Set(user.id),
        credential_policy: Set(serde_json::to_value(Some(&user.credential_policy))?),
        ..Default::default()
    }
    .update(db)
    .await?;

    info!("All done. You can now log in");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_username_of_several_users_is_refused_with_the_way_out() {
        let names = ["Émile", "alice", "bob", "émile"].map(str::to_owned);

        for name in ["alice", "bob"] {
            assert!(refuse_shared_username(&names, name).is_ok(), "{name}");
        }
        for name in ["Émile", "émile"] {
            let refusal = refuse_shared_username(&names, name)
                .unwrap_err()
                .to_string();
            for part in ["Émile, émile", "--enable-admin-token", "create-user"] {
                assert!(refusal.contains(part), "{part:?} is not in {refusal:?}");
            }
        }
    }
}
