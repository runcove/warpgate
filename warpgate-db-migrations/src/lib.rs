use std::fmt::Display;

use sea_orm::{DatabaseBackend, DatabaseConnection, TransactionTrait};
use sea_orm_migration::MigrationTrait;
use sea_orm_migration::prelude::*;

mod m00001_create_ticket;
mod m00002_create_session;
mod m00003_create_recording;
mod m00004_create_known_host;
mod m00005_create_log_entry;
mod m00006_add_session_protocol;
mod m00007_targets_and_roles;
mod m00008_users;
mod m00009_credential_models;
mod m00010_parameters;
mod m00011_rsa_key_algos;
mod m00012_add_openssh_public_key_label;
mod m00013_add_openssh_public_key_dates;
mod m00014_api_tokens;
mod m00015_fix_public_key_dates;
mod m00016_fix_public_key_length;
mod m00017_descriptions;
mod m00018_ticket_description;
mod m00019_rate_limits;
mod m00020_ldap_server;
mod m00020_target_groups;
mod m00021_user_ldap_link;
mod m00023_ldap_username_attribute;
mod m00024_ssh_key_attribute;
mod m00025_ldap_uuid_attribute;
mod m00025_ssh_client_auth;
mod m00027_ca;
mod m00028_certificate_credentials;
mod m00029_certificate_revocation;
mod m00030_add_recording_metadata;
mod m00031_minimize_password_login;
mod m00032_admin_roles;
mod m00033_add_log_target;
mod m00034_add_log_related_fields;
mod m00035_ticket_user_target_id;
mod m00036_user_role_expiry_history;
mod m00037_allowed_ip_range;
mod m00037_database_target_auth;
mod m00037_show_session_menu;
mod m00038_fix_target_auth_tags;
mod m00041_fix_user_role_assignment_dates;
mod m00042_database_target_auth_again;
mod m00043_unique_usernames;
mod m00044_ticket_requests;
mod m00045_role_default_flag;
mod m00046_max_api_token_duration;
mod m00047_record_scp;
mod m00048_target_click_action;
mod m00049_text_columns;
mod m00050_password_policy;
mod m00051_tutorial_dismissed;
mod m00052_log_text_column;
mod m00053_login_protection;
mod m00054_login_protection_params;
mod m00055_ssh_banner;
mod m00056_web_ssh_enabled;
mod m00057_password_login_mode;
mod m00058_analytics;
mod m00059_web_auth_max_age;
mod m00060_recording_generation;
mod m00061_rename_web_ssh_enabled;
mod m00062_web_approval_grace_period;
mod m00063_recordings_storage;
mod m00064_cluster;
mod m00065_authorization_indexes;
mod m00066_cluster_token;
mod m00067_node_tls_pin;
mod m00068_rename_ssh_banner;
mod m00069_ssh_client_keys;
mod m00070_http_sessions;
mod m00071_ssh_host_key_verification;
mod m00072_session_node_id_not_null;
mod m00073_redact_session_target_snapshots;
mod m00074_encryption_key_rotation;
mod m00075_hash_ticket_and_api_token_secrets;
mod m00076_open_targets_in_new_tab;
mod m00077_session_user_target_id;
mod m00078_assignment_composite_pks;
mod m00079_unique_target_and_group_names;
mod m00080_user_and_target_sessions;
mod m00081_http_session_user_session_id;
mod m00082_target_session_columns;
mod m00083_record_desktop_keyboard_input;
mod m00084_mfa_enforcement;
mod m00085_default_credential_policy;
mod m00086_jit_session_approval;
mod m00087_drop_null_target_options;
mod m00088_ssh_host_keys;
mod m00089_secret_backends;
mod m00090_logo;
mod m00091_drop_cluster_token;
mod m00092_http_session_sso_identity;
mod m00093_log_session_id_nullable;
mod m00094_unique_role_names;

// cove-patch migrations. Their names are frozen: SeaORM identifies a migration
// by its module-name string (`DeriveMigrationName`) and decides what is pending
// by comparing name sets, and these names are already recorded as applied on
// our live database. Renaming, renumbering or deleting one makes startup fail
// with "Migration file of version '...' is missing" before anything runs.
// Position in the `migrations()` vec is what orders execution, not the name, so
// they are registered after upstream's and a fresh database applies them last.
mod m00040_credentials_public_key_user_id_index;
mod m00041_credentials_public_key_last_sso_at;
// Kept registered although nothing reads the column any more: the Kubernetes
// step-up gate was dropped in the 0.29.1 upgrade, the migration record was not.
mod m00042_credentials_certificate_last_sso_at;
// Opt-in auto-redirect to the sole SSO provider. Upstream owns a different
// `m00059_web_auth_max_age`; the numeric prefix collides but the module name
// (and therefore the migration identity) does not.
mod m00059_sso_auto_redirect;
// Addresses exempt from the per-address login block (the per-username limit
// still applies). `cove` in the name keeps it clear of any upstream m00080.
mod m00080_cove_lp_ip_exempt_cidrs;
// Indexes on open sessions for the cluster reaper's two 15 s sweeps.
mod m00089_cove_open_session_indexes;
// Sessions still to be closed after their ticket was deleted, kept so the close
// survives a node restart.
mod m00090_cove_pending_session_closes;
// Users whose sessions are all still to be closed after a saved edit.
mod m00095_cove_pending_user_closes;
// One-time handoffs of a sign-in to a host bound to an HTTP target.
mod m00096_cove_http_handoffs;
// The latest SSO sign-in of each HTTP user session.
mod m00097_cove_http_sso_stamps;
// Keys that sign session statements for HTTP targets with `signed_statement`.
mod m00098_cove_statement_keys;
// The SSO stamp of the web session that decided a session approval.
mod m00099_cove_approval_sso_stamp;
// The user that created each target, which a limited admin user is held to.
mod m00100_cove_target_creator;
// Replaces `tickets.self_service` with `origin`, so a ticket issued by auto-approval
// stops working once its user loses role access. Upstream's own name and number,
// so a later rebase onto upstream sees it as the same migration.
mod m00104_ticket_origin;

pub(crate) mod helpers;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m00001_create_ticket::Migration),
            Box::new(m00002_create_session::Migration),
            Box::new(m00003_create_recording::Migration),
            Box::new(m00004_create_known_host::Migration),
            Box::new(m00005_create_log_entry::Migration),
            Box::new(m00006_add_session_protocol::Migration),
            Box::new(m00007_targets_and_roles::Migration),
            Box::new(m00008_users::Migration),
            Box::new(m00009_credential_models::Migration),
            Box::new(m00010_parameters::Migration),
            Box::new(m00011_rsa_key_algos::Migration),
            Box::new(m00012_add_openssh_public_key_label::Migration),
            Box::new(m00013_add_openssh_public_key_dates::Migration),
            Box::new(m00014_api_tokens::Migration),
            Box::new(m00015_fix_public_key_dates::Migration),
            Box::new(m00016_fix_public_key_length::Migration),
            Box::new(m00017_descriptions::Migration),
            Box::new(m00018_ticket_description::Migration),
            Box::new(m00019_rate_limits::Migration),
            Box::new(m00020_target_groups::Migration),
            Box::new(m00020_ldap_server::Migration),
            Box::new(m00021_user_ldap_link::Migration),
            Box::new(m00023_ldap_username_attribute::Migration),
            Box::new(m00024_ssh_key_attribute::Migration),
            Box::new(m00025_ldap_uuid_attribute::Migration),
            Box::new(m00025_ssh_client_auth::Migration),
            Box::new(m00027_ca::Migration),
            Box::new(m00028_certificate_credentials::Migration),
            Box::new(m00029_certificate_revocation::Migration),
            Box::new(m00030_add_recording_metadata::Migration),
            Box::new(m00031_minimize_password_login::Migration),
            Box::new(m00032_admin_roles::Migration),
            Box::new(m00033_add_log_target::Migration),
            Box::new(m00034_add_log_related_fields::Migration),
            Box::new(m00035_ticket_user_target_id::Migration),
            Box::new(m00036_user_role_expiry_history::Migration),
            Box::new(m00037_database_target_auth::Migration),
            Box::new(m00038_fix_target_auth_tags::Migration),
            Box::new(m00037_show_session_menu::Migration),
            Box::new(m00037_allowed_ip_range::Migration),
            Box::new(m00041_fix_user_role_assignment_dates::Migration),
            Box::new(m00042_database_target_auth_again::Migration),
            Box::new(m00043_unique_usernames::Migration),
            Box::new(m00044_ticket_requests::Migration),
            Box::new(m00045_role_default_flag::Migration),
            Box::new(m00046_max_api_token_duration::Migration),
            Box::new(m00047_record_scp::Migration),
            Box::new(m00048_target_click_action::Migration),
            Box::new(m00049_text_columns::Migration),
            Box::new(m00050_password_policy::Migration),
            Box::new(m00051_tutorial_dismissed::Migration),
            Box::new(m00052_log_text_column::Migration),
            Box::new(m00053_login_protection::Migration),
            Box::new(m00054_login_protection_params::Migration),
            Box::new(m00055_ssh_banner::Migration),
            Box::new(m00056_web_ssh_enabled::Migration),
            Box::new(m00057_password_login_mode::Migration),
            Box::new(m00058_analytics::Migration),
            Box::new(m00059_web_auth_max_age::Migration),
            Box::new(m00060_recording_generation::Migration),
            Box::new(m00061_rename_web_ssh_enabled::Migration),
            Box::new(m00062_web_approval_grace_period::Migration),
            Box::new(m00063_recordings_storage::Migration),
            Box::new(m00064_cluster::Migration),
            Box::new(m00065_authorization_indexes::Migration),
            Box::new(m00066_cluster_token::Migration),
            Box::new(m00067_node_tls_pin::Migration),
            Box::new(m00068_rename_ssh_banner::Migration),
            Box::new(m00069_ssh_client_keys::Migration),
            Box::new(m00070_http_sessions::Migration),
            Box::new(m00071_ssh_host_key_verification::Migration),
            Box::new(m00072_session_node_id_not_null::Migration),
            Box::new(m00073_redact_session_target_snapshots::Migration),
            Box::new(m00074_encryption_key_rotation::Migration),
            Box::new(m00075_hash_ticket_and_api_token_secrets::Migration),
            Box::new(m00076_open_targets_in_new_tab::Migration),
            Box::new(m00077_session_user_target_id::Migration),
            Box::new(m00078_assignment_composite_pks::Migration),
            Box::new(m00079_unique_target_and_group_names::Migration),
            Box::new(m00080_user_and_target_sessions::Migration),
            Box::new(m00081_http_session_user_session_id::Migration),
            Box::new(m00082_target_session_columns::Migration),
            Box::new(m00083_record_desktop_keyboard_input::Migration),
            Box::new(m00084_mfa_enforcement::Migration),
            Box::new(m00085_default_credential_policy::Migration),
            Box::new(m00086_jit_session_approval::Migration),
            Box::new(m00087_drop_null_target_options::Migration),
            Box::new(m00088_ssh_host_keys::Migration),
            Box::new(m00089_secret_backends::Migration),
            Box::new(m00090_logo::Migration),
            Box::new(m00091_drop_cluster_token::Migration),
            Box::new(m00092_http_session_sso_identity::Migration),
            Box::new(m00093_log_session_id_nullable::Migration),
            Box::new(m00094_unique_role_names::Migration),
            // cove-patch migrations registered after upstream's - see the mod block above.
            Box::new(m00040_credentials_public_key_user_id_index::Migration),
            Box::new(m00041_credentials_public_key_last_sso_at::Migration),
            Box::new(m00042_credentials_certificate_last_sso_at::Migration),
            Box::new(m00059_sso_auto_redirect::Migration),
            Box::new(m00080_cove_lp_ip_exempt_cidrs::Migration),
            Box::new(m00089_cove_open_session_indexes::Migration),
            Box::new(m00090_cove_pending_session_closes::Migration),
            Box::new(m00095_cove_pending_user_closes::Migration),
            Box::new(m00096_cove_http_handoffs::Migration),
            Box::new(m00097_cove_http_sso_stamps::Migration),
            Box::new(m00098_cove_statement_keys::Migration),
            Box::new(m00099_cove_approval_sso_stamp::Migration),
            Box::new(m00100_cove_target_creator::Migration),
            Box::new(m00104_ticket_origin::Migration),
        ]
    }
}

const MIGRATION_LOCK_KEY: i64 = 0x1337_1337_1337_1337;

async fn run_locked<
    RF: Future<Output = Result<R, DbErr>> + Send,
    F: FnOnce() -> RF + Send,
    R: Send,
>(
    connection: &DatabaseConnection,
    key: impl Display,
    f: F,
) -> Result<R, DbErr> {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement, TransactionTrait};

    match connection.get_database_backend() {
        DatabaseBackend::Postgres => {
            let lock = connection.begin().await?;
            // lock is tx scoped
            lock.execute(Statement::from_string(
                DatabaseBackend::Postgres,
                format!("SELECT pg_advisory_xact_lock({key})"),
            ))
            .await?;
            let result = f().await;
            lock.commit().await?;
            result
        }
        DatabaseBackend::MySql => {
            let lock = connection.begin().await?;
            // lock is session scoped
            lock.execute(Statement::from_string(
                DatabaseBackend::MySql,
                format!("SELECT GET_LOCK('warpgate_migration_{key}', -1)"),
            ))
            .await?;
            let result = f().await;
            let release = lock
                .execute(Statement::from_string(
                    DatabaseBackend::MySql,
                    format!("SELECT RELEASE_LOCK('warpgate_migration_{key}')"),
                ))
                .await;
            lock.commit().await?;
            release?;
            result
        }
        DatabaseBackend::Sqlite => f().await,
    }
}

/// Migrations need an explicit TX on SQLite, otherwise pooled connections
/// might see different DB state
pub async fn migrate_database(connection: &DatabaseConnection) -> Result<(), DbErr> {
    run_locked(connection, MIGRATION_LOCK_KEY, async move || {
        run_maybe_in_tx(connection, Direction::Up, None).await
    })
    .await?;

    Ok(())
}

/// Apply `steps` pending migrations, under the same lock as
/// [`migrate_database`], so they never run alongside a node starting up and
/// migrating forward, or a rollback.
pub async fn migrate_database_up(connection: &DatabaseConnection, steps: u32) -> Result<(), DbErr> {
    run_locked(connection, MIGRATION_LOCK_KEY, async move || {
        run_maybe_in_tx(connection, Direction::Up, Some(steps)).await
    })
    .await
}

/// Revert `steps` applied migrations, under the same lock as
/// [`migrate_database`], so a rollback never runs alongside a node starting up
/// and migrating forward.
pub async fn migrate_database_down(
    connection: &DatabaseConnection,
    steps: u32,
) -> Result<(), DbErr> {
    run_locked(connection, MIGRATION_LOCK_KEY, async move || {
        run_maybe_in_tx(connection, Direction::Down, Some(steps)).await
    })
    .await
}

enum Direction {
    Up,
    Down,
}

/// Migrations need an explicit TX on SQLite (only), otherwise pooled connections
/// might see different DB state
async fn run_maybe_in_tx(
    connection: &DatabaseConnection,
    direction: Direction,
    steps: Option<u32>,
) -> Result<(), DbErr> {
    if connection.get_database_backend() == DatabaseBackend::Sqlite {
        let tx = connection.begin().await?;
        run(&tx, direction, steps).await?;
        tx.commit().await
    } else {
        run(connection, direction, steps).await
    }
}

async fn run<'c, C: IntoSchemaManagerConnection<'c>>(
    db: C,
    direction: Direction,
    steps: Option<u32>,
) -> Result<(), DbErr> {
    match direction {
        Direction::Up => Migrator::up(db, steps).await,
        Direction::Down => Migrator::down(db, steps).await,
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{ConnectOptions, Database};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::{migrate_database, migrate_database_down, migrate_database_up};

    /// The full chain, and a step back and forth, through a pooled file-backed
    /// SQLite connection - the shape a real install uses.
    #[tokio::test]
    async fn sqlite_migrations_run_through_a_pool() {
        set_config_migration_values(ConfigMigrationValues::default());
        let path = std::env::temp_dir().join(format!(
            "warpgate-migrations-{}.sqlite3",
            std::process::id()
        ));
        let mut opt = ConnectOptions::new(format!("sqlite://{}?mode=rwc", path.display()));
        opt.max_connections(100);
        let db = Database::connect(opt).await.unwrap();

        migrate_database(&db).await.unwrap();
        migrate_database_down(&db, 1).await.unwrap();
        migrate_database_up(&db, 1).await.unwrap();

        db.close().await.unwrap();
        std::fs::remove_file(path).unwrap();
    }

    async fn table_exists(db: &sea_orm::DatabaseConnection, table: &str) -> bool {
        use sea_orm::{ConnectionTrait, Statement};
        db.query_one(Statement::from_sql_and_values(
            db.get_database_backend(),
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            [table.into()],
        ))
        .await
        .unwrap()
        .is_some()
    }

    async fn applied(db: &sea_orm::DatabaseConnection, version: &str) -> bool {
        use sea_orm::{ConnectionTrait, Statement};
        db.query_one(Statement::from_sql_and_values(
            db.get_database_backend(),
            "SELECT version FROM seaql_migrations WHERE version = ?",
            [version.into()],
        ))
        .await
        .unwrap()
        .is_some()
    }

    /// Rolls back every applied migration after `version` in the migrator's
    /// list, so a test of the migrations up to `version` starts from the right
    /// place however many later migrations the chain gains. sea-orm reverts
    /// the last applied migrations of that list, in list order, so the count
    /// is taken from the list's tail, never from sorting the names.
    async fn roll_back_newer_than(db: &sea_orm::DatabaseConnection, version: &str) {
        let newer = applied_in_list_tail(db, version, 1).await;
        if newer > 0 {
            migrate_database_down(db, newer).await.unwrap();
        }
    }

    /// Rolls back `version` and every applied migration after it in the
    /// migrator's list.
    async fn roll_back_from(db: &sea_orm::DatabaseConnection, version: &str) {
        let from = applied_in_list_tail(db, version, 0).await;
        assert!(from > 0, "{version} is not applied");
        migrate_database_down(db, from).await.unwrap();
    }

    /// How many applied migrations sit in the migrator's list from `skip`
    /// entries after `version` onward (`skip` 0 includes `version` itself).
    async fn applied_in_list_tail(
        db: &sea_orm::DatabaseConnection,
        version: &str,
        skip: usize,
    ) -> u32 {
        use sea_orm::{ConnectionTrait, Statement};
        use sea_orm_migration::prelude::{MigrationName, MigratorTrait};
        let rows = db
            .query_all(Statement::from_string(
                db.get_database_backend(),
                "SELECT version FROM seaql_migrations",
            ))
            .await
            .unwrap();
        let applied: std::collections::HashSet<String> = rows
            .iter()
            .map(|row| row.try_get::<String>("", "version").unwrap())
            .collect();
        let names: Vec<String> = super::Migrator::migrations()
            .iter()
            .map(|migration| migration.name().to_string())
            .collect();
        let position = names
            .iter()
            .position(|name| name == version)
            .unwrap_or_else(|| panic!("{version} is not in the migrator's list"));
        let count = names
            .iter()
            .skip(position + skip)
            .filter(|name| applied.contains(*name))
            .count();
        count.try_into().unwrap()
    }

    /// Rolling back the two cove HTTP handoff migrations refuses while any
    /// `http_sessions` row remains, and the refusal leaves both tables and
    /// their `seaql_migrations` rows in place. With the rows gone it succeeds.
    #[tokio::test]
    async fn rolling_back_cove_http_migrations_requires_no_http_sessions() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let path = std::env::temp_dir().join(format!(
            "warpgate-migrations-sessions-{}.sqlite3",
            std::process::id()
        ));
        let mut opt = ConnectOptions::new(format!("sqlite://{}?mode=rwc", path.display()));
        opt.max_connections(100);
        let db = Database::connect(opt).await.unwrap();
        migrate_database(&db).await.unwrap();
        // Later migrations come after these two: set them aside so the
        // rollback under test starts at m00097.
        roll_back_newer_than(&db, "m00097_cove_http_sso_stamps").await;

        let tables = ["cove_http_handoffs", "cove_http_sso_stamps"];
        let versions = ["m00096_cove_http_handoffs", "m00097_cove_http_sso_stamps"];
        let backend = db.get_database_backend();
        db.execute(Statement::from_string(
            backend,
            "INSERT INTO http_sessions (id, expires, data, updated) \
             VALUES ('s1', NULL, '{}', CURRENT_TIMESTAMP)",
        ))
        .await
        .unwrap();

        let error = migrate_database_down(&db, 2).await.unwrap_err().to_string();
        assert!(error.contains("m00097_cove_http_sso_stamps"), "{error}");
        assert!(error.contains("DELETE FROM http_sessions;"), "{error}");
        for (table, version) in tables.iter().zip(versions) {
            assert!(table_exists(&db, table).await, "{table} dropped");
            assert!(applied(&db, version).await, "{version} unrecorded");
        }

        db.execute(Statement::from_string(backend, "DELETE FROM http_sessions"))
            .await
            .unwrap();
        migrate_database_down(&db, 2).await.unwrap();
        for (table, version) in tables.iter().zip(versions) {
            assert!(!table_exists(&db, table).await, "{table} kept");
            assert!(!applied(&db, version).await, "{version} still recorded");
        }
        assert!(applied(&db, "m00095_cove_pending_user_closes").await);

        db.close().await.unwrap();
        std::fs::remove_file(path).unwrap();
    }

    /// A rollback left one step done (m00097 reverted, a session written
    /// before m00096) is finished by deleting the rows again and reverting
    /// m00096 alone: m00096 refuses on its own while a row remains, keeping
    /// its table and its `seaql_migrations` row.
    #[tokio::test]
    async fn rolling_back_m00096_alone_requires_no_http_sessions() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let path = std::env::temp_dir().join(format!(
            "warpgate-migrations-m00096-{}.sqlite3",
            std::process::id()
        ));
        let mut opt = ConnectOptions::new(format!("sqlite://{}?mode=rwc", path.display()));
        opt.max_connections(100);
        let db = Database::connect(opt).await.unwrap();
        migrate_database(&db).await.unwrap();
        // Later migrations come after these two: set them aside so the
        // rollback under test starts at m00097.
        roll_back_newer_than(&db, "m00097_cove_http_sso_stamps").await;

        migrate_database_down(&db, 1).await.unwrap();
        assert!(!table_exists(&db, "cove_http_sso_stamps").await);
        assert!(!applied(&db, "m00097_cove_http_sso_stamps").await);

        let backend = db.get_database_backend();
        db.execute(Statement::from_string(
            backend,
            "INSERT INTO http_sessions (id, expires, data, updated) \
             VALUES ('s1', NULL, '{}', CURRENT_TIMESTAMP)",
        ))
        .await
        .unwrap();

        let error = migrate_database_down(&db, 1).await.unwrap_err().to_string();
        assert!(
            error.contains("refusing to roll back m00096_cove_http_handoffs"),
            "{error}"
        );
        assert!(error.contains("DELETE FROM http_sessions;"), "{error}");
        assert!(table_exists(&db, "cove_http_handoffs").await);
        assert!(applied(&db, "m00096_cove_http_handoffs").await);

        db.execute(Statement::from_string(backend, "DELETE FROM http_sessions"))
            .await
            .unwrap();
        migrate_database_down(&db, 1).await.unwrap();
        assert!(!table_exists(&db, "cove_http_handoffs").await);
        assert!(!applied(&db, "m00096_cove_http_handoffs").await);
        assert!(applied(&db, "m00095_cove_pending_user_closes").await);

        db.close().await.unwrap();
        std::fs::remove_file(path).unwrap();
    }

    /// Rolling back the statement-key migration refuses while any
    /// `http_sessions` row remains, before it drops anything: the table and
    /// the `seaql_migrations` row stay. With the rows gone it succeeds.
    #[tokio::test]
    async fn rolling_back_statement_keys_requires_no_http_sessions() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        // Later migrations come after the statement keys: set them aside so
        // the rollback under test starts at m00098.
        roll_back_newer_than(&db, "m00098_cove_statement_keys").await;

        let backend = db.get_database_backend();
        db.execute(Statement::from_string(
            backend,
            "INSERT INTO http_sessions (id, expires, data, updated) \
             VALUES ('s1', NULL, '{}', CURRENT_TIMESTAMP)",
        ))
        .await
        .unwrap();

        let error = migrate_database_down(&db, 1).await.unwrap_err().to_string();
        assert!(
            error.contains("refusing to roll back m00098_cove_statement_keys"),
            "{error}"
        );
        assert!(table_exists(&db, "cove_statement_keys").await);
        assert!(applied(&db, "m00098_cove_statement_keys").await);

        db.execute(Statement::from_string(backend, "DELETE FROM http_sessions"))
            .await
            .unwrap();
        migrate_database_down(&db, 1).await.unwrap();
        assert!(!table_exists(&db, "cove_statement_keys").await);
        assert!(!applied(&db, "m00098_cove_statement_keys").await);
    }

    /// The statement-key table comes with its own migration, on a database
    /// that already ran the earlier ones, and keeps one row per slot.
    #[tokio::test]
    async fn statement_keys_table_applies_to_an_existing_database() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        roll_back_from(&db, "m00098_cove_statement_keys").await;
        assert!(
            db.execute_unprepared("SELECT kid FROM cove_statement_keys")
                .await
                .is_err()
        );

        migrate_database_up(&db, 1).await.unwrap();
        migrate_database_up(&db, 1).await.unwrap();
        migrate_database_up(&db, 1).await.unwrap();
        let insert = |kid: &str, slot: &str| {
            Statement::from_string(
                db.get_database_backend(),
                format!(
                    "INSERT INTO cove_statement_keys (kid, public_key, secret_key, slot, created_at) \
                     VALUES ('{kid}', 'p', 's', '{slot}', '2026-01-01T00:00:00Z')"
                ),
            )
        };
        db.execute(insert("a", "active")).await.unwrap();
        db.execute(insert("b", "next")).await.unwrap();
        // At most one row per slot.
        assert!(db.execute(insert("c", "active")).await.is_err());
    }

    /// The creator column comes with its migration on a database that
    /// already ran the earlier ones, starts empty on existing rows, and is
    /// dropped again by the rollback without touching them.
    #[tokio::test]
    async fn target_creator_column_applies_and_rolls_back() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        roll_back_from(&db, "m00100_cove_target_creator").await;
        assert!(!applied(&db, "m00100_cove_target_creator").await);
        for table in ["targets", "users"] {
            assert!(
                db.execute_unprepared(&format!("SELECT creator_user_id FROM {table}"))
                    .await
                    .is_err()
            );
        }
        db.execute_unprepared(
            "INSERT INTO targets (id, name, description, kind, options, ticket_requests_disabled, \
             ticket_require_approval, require_approval) \
             VALUES ('00000000-0000-0000-0000-000000000001', 'old', '', 'http', '{}', 0, 0, 0)",
        )
        .await
        .unwrap();

        migrate_database_up(&db, 1).await.unwrap();
        assert!(applied(&db, "m00100_cove_target_creator").await);
        db.execute_unprepared("SELECT creator_user_id FROM users")
            .await
            .unwrap();
        let row = db
            .query_one(Statement::from_string(
                db.get_database_backend(),
                "SELECT creator_user_id FROM targets WHERE name = 'old'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<Option<String>>(0).unwrap(), None);

        migrate_database_down(&db, 1).await.unwrap();
        assert!(!applied(&db, "m00100_cove_target_creator").await);
        for table in ["targets", "users"] {
            assert!(
                db.execute_unprepared(&format!("SELECT creator_user_id FROM {table}"))
                    .await
                    .is_err()
            );
        }
        let kept = db
            .query_one(Statement::from_string(
                db.get_database_backend(),
                "SELECT name FROM targets",
            ))
            .await
            .unwrap();
        assert!(kept.is_some());
    }

    /// The approval-stamp migration adds one nullable column to
    /// `session_approval_requests` and drops it again.
    #[tokio::test]
    async fn approval_sso_stamp_column_is_added_and_dropped() {
        use sea_orm::ConnectionTrait;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        assert!(applied(&db, "m00099_cove_approval_sso_stamp").await);
        db.execute_unprepared("SELECT resolved_sso_at FROM session_approval_requests")
            .await
            .unwrap();

        roll_back_from(&db, "m00099_cove_approval_sso_stamp").await;
        assert!(!applied(&db, "m00099_cove_approval_sso_stamp").await);
        assert!(
            db.execute_unprepared("SELECT resolved_sso_at FROM session_approval_requests")
                .await
                .is_err()
        );
    }
}
