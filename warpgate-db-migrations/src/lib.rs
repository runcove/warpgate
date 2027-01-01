use std::fmt::Display;

use sea_orm::{DatabaseBackend, DatabaseConnection};
use sea_orm_migration::MigrationTrait;
use sea_orm_migration::prelude::*;
use warpgate_db_entities::begin_write;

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
mod m00095_kubernetes_sessions;
mod m00096_resource_provider;
mod m00097_ssh_client_key_provider;
mod m00098_gitops_sync;
mod m00099_unique_admin_role_names;
mod m00100_admin_role_builtin;
mod m00101_s3_blank_prefix_keys;
mod m00102_recording_node_id;
mod m00103_ldap_object_uuid_type;
mod m00104_ticket_origin;
mod m00105_sso_credential_subject;
mod m00106_gitops_and_ssh_key_permissions;
mod m00107_preauth_limits;
mod m00108_ssh_post_quantum_host_key;
mod m00109_post_quantum_policy;
mod m00110_ssh_post_quantum_client_key;
mod m00111_post_quantum_services;

// cove-patch migrations. Their names are frozen: SeaORM identifies a migration
// by its module-name string (`DeriveMigrationName`) and decides what is pending
// by comparing name sets, and these names are already recorded as applied on
// our live database. Renaming, renumbering or deleting one makes startup fail
// with "Migration file of version '...' is missing" before anything runs.
//
// The order of the `migrations()` vec is what a rollback follows: SeaORM
// reverts the applied migrations from the end of the vec, whatever the order
// they were applied in. So the vec starts with the previous release's list,
// unchanged, and whatever a release adds, upstream's or ours, goes at the end.
// Then a rollback to the previous release reverts only what this release
// added, and keeps the data in our own columns and tables.
//
// That is why the 13 below and `m00104_ticket_origin`, which v0.30.2-cove.50
// took from upstream early, come right after m00094, and the rest of
// upstream's m00095 to m00111 after them. Upstream's numbers m00095 to m00100
// are other migrations (`m00095_kubernetes_sessions` and so on): the numeric
// prefix collides with ours, the module name does not.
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
// The user that created each target and user, which a limited admin user is held to.
mod m00100_cove_target_creator;
// When each browser session signed in, which its fixed lifetime counts from.
mod m00112_cove_http_signed_in;
// The browser session that each web terminal and desktop was opened from.
mod m00113_cove_session_opened_from;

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
            // cove-patch migrations, in the place v0.30.2-cove.50 has them: see the
            // mod block above. Up to m00104 this is that release's whole list.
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
            // Added after v0.30.2-cove.50.
            Box::new(m00095_kubernetes_sessions::Migration),
            Box::new(m00096_resource_provider::Migration),
            Box::new(m00097_ssh_client_key_provider::Migration),
            Box::new(m00098_gitops_sync::Migration),
            Box::new(m00099_unique_admin_role_names::Migration),
            Box::new(m00100_admin_role_builtin::Migration),
            Box::new(m00101_s3_blank_prefix_keys::Migration),
            Box::new(m00102_recording_node_id::Migration),
            Box::new(m00103_ldap_object_uuid_type::Migration),
            Box::new(m00105_sso_credential_subject::Migration),
            Box::new(m00106_gitops_and_ssh_key_permissions::Migration),
            Box::new(m00107_preauth_limits::Migration),
            Box::new(m00108_ssh_post_quantum_host_key::Migration),
            Box::new(m00109_post_quantum_policy::Migration),
            Box::new(m00110_ssh_post_quantum_client_key::Migration),
            Box::new(m00111_post_quantum_services::Migration),
            Box::new(m00112_cove_http_signed_in::Migration),
            Box::new(m00113_cove_session_opened_from::Migration),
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
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    match connection.get_database_backend() {
        DatabaseBackend::Postgres => {
            let lock = begin_write(connection).await?;
            // lock is tx scoped
            lock.execute_raw(Statement::from_string(
                DatabaseBackend::Postgres,
                format!("SELECT pg_advisory_xact_lock({key})"),
            ))
            .await?;
            let result = f().await;
            lock.commit().await?;
            result
        }
        DatabaseBackend::MySql => {
            let lock = begin_write(connection).await?;
            // lock is session scoped
            lock.execute_raw(Statement::from_string(
                DatabaseBackend::MySql,
                format!("SELECT GET_LOCK('warpgate_migration_{key}', -1)"),
            ))
            .await?;
            let result = f().await;
            let release = lock
                .execute_raw(Statement::from_string(
                    DatabaseBackend::MySql,
                    format!("SELECT RELEASE_LOCK('warpgate_migration_{key}')"),
                ))
                .await;
            lock.commit().await?;
            release?;
            result
        }
        DatabaseBackend::Sqlite => f().await,
        backend => Err(DbErr::Migration(format!(
            "unsupported database backend: {backend:?}"
        ))),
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

pub async fn has_pending_migrations(connection: &DatabaseConnection) -> Result<bool, DbErr> {
    Ok(!Migrator::get_pending_migrations(connection)
        .await?
        .is_empty())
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
        let tx = begin_write(connection).await?;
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

/// Applies every migration that runs before `name`, so a test can seed the
/// schema that migration starts from
#[cfg(all(test, feature = "sqlite"))]
pub(crate) async fn migrate_up_to(db: &DatabaseConnection, name: &str) {
    let steps = Migrator::migrations()
        .iter()
        .position(|migration| migration.name() == name)
        .unwrap();
    Migrator::up(db, Some(steps.try_into().unwrap()))
        .await
        .unwrap();
}

#[cfg(test)]
mod tests {
    use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sea_orm::{Database, SqlxSqliteConnector};
    use sea_orm_migration::MigratorTrait;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::{migrate_database, migrate_database_down, migrate_database_up};

    /// The full chain, and a step back and forth, through a pooled file-backed
    /// SQLite connection - the shape a real install uses.
    #[tokio::test]
    async fn sqlite_migrations_run_through_a_pool() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        // Opened by filename: a Windows path does not survive a `sqlite:` URL
        let pool = SqlitePoolOptions::new()
            .max_connections(100)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("db.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);

        migrate_database(&db).await.unwrap();
        migrate_database_down(&db, 1).await.unwrap();
        migrate_database_up(&db, 1).await.unwrap();

        db.close().await.unwrap();
    }

    fn names() -> Vec<String> {
        super::Migrator::migrations()
            .iter()
            .map(|m| m.name().to_owned())
            .collect()
    }

    /// How many migrations to revert on a fully migrated database so that
    /// `name` is the last one reverted.
    fn steps_through(name: &str) -> u32 {
        let names = names();
        let position = names.iter().position(|n| n == name).unwrap();
        (names.len() - position).try_into().unwrap()
    }

    /// How many migrations to revert on a fully migrated database so that
    /// `name` is the next one to go.
    fn steps_down_to(name: &str) -> u32 {
        steps_through(name) - 1
    }

    /// A file-backed SQLite database through a pool, as a real install uses.
    async fn pooled_sqlite(dir: &tempfile::TempDir) -> sea_orm::DatabaseConnection {
        let pool = SqlitePoolOptions::new()
            .max_connections(100)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("db.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        SqlxSqliteConnector::from_sqlx_sqlite_pool(pool)
    }

    async fn table_exists(db: &sea_orm::DatabaseConnection, table: &str) -> bool {
        use sea_orm::{ConnectionTrait, Statement};
        db.query_one_raw(Statement::from_sql_and_values(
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
        db.query_one_raw(Statement::from_sql_and_values(
            db.get_database_backend(),
            "SELECT version FROM seaql_migrations WHERE version = ?",
            [version.into()],
        ))
        .await
        .unwrap()
        .is_some()
    }

    /// Rolling back the two cove HTTP handoff migrations refuses while any
    /// `http_sessions` row remains, and the refusal leaves both tables and
    /// their `seaql_migrations` rows in place. With the rows gone it succeeds.
    #[tokio::test]
    async fn rolling_back_cove_http_migrations_requires_no_http_sessions() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let db = pooled_sqlite(&dir).await;
        migrate_database(&db).await.unwrap();
        // Set the later migrations aside, so the rollback under test starts at m00097.
        migrate_database_down(&db, steps_down_to("m00097_cove_http_sso_stamps"))
            .await
            .unwrap();

        let tables = ["cove_http_handoffs", "cove_http_sso_stamps"];
        let versions = ["m00096_cove_http_handoffs", "m00097_cove_http_sso_stamps"];
        let backend = db.get_database_backend();
        db.execute_raw(Statement::from_string(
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

        db.execute_raw(Statement::from_string(backend, "DELETE FROM http_sessions"))
            .await
            .unwrap();
        migrate_database_down(&db, 2).await.unwrap();
        for (table, version) in tables.iter().zip(versions) {
            assert!(!table_exists(&db, table).await, "{table} kept");
            assert!(!applied(&db, version).await, "{version} still recorded");
        }
        assert!(applied(&db, "m00095_cove_pending_user_closes").await);

        db.close().await.unwrap();
    }

    /// A rollback left one step done (m00097 reverted, a session written
    /// before m00096) is finished by deleting the rows again and reverting
    /// m00096 alone: m00096 refuses on its own while a row remains, keeping
    /// its table and its `seaql_migrations` row.
    #[tokio::test]
    async fn rolling_back_m00096_alone_requires_no_http_sessions() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let db = pooled_sqlite(&dir).await;
        migrate_database(&db).await.unwrap();
        // Set the later migrations aside, so the rollback under test starts at m00097.
        migrate_database_down(&db, steps_down_to("m00097_cove_http_sso_stamps"))
            .await
            .unwrap();

        migrate_database_down(&db, 1).await.unwrap();
        assert!(!table_exists(&db, "cove_http_sso_stamps").await);
        assert!(!applied(&db, "m00097_cove_http_sso_stamps").await);

        let backend = db.get_database_backend();
        db.execute_raw(Statement::from_string(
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

        db.execute_raw(Statement::from_string(backend, "DELETE FROM http_sessions"))
            .await
            .unwrap();
        migrate_database_down(&db, 1).await.unwrap();
        assert!(!table_exists(&db, "cove_http_handoffs").await);
        assert!(!applied(&db, "m00096_cove_http_handoffs").await);
        assert!(applied(&db, "m00095_cove_pending_user_closes").await);

        db.close().await.unwrap();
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
        // Set the later migrations aside.
        migrate_database_down(&db, steps_down_to("m00098_cove_statement_keys"))
            .await
            .unwrap();

        let backend = db.get_database_backend();
        db.execute_raw(Statement::from_string(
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

        db.execute_raw(Statement::from_string(backend, "DELETE FROM http_sessions"))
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
        migrate_database_down(&db, steps_through("m00098_cove_statement_keys"))
            .await
            .unwrap();
        assert!(
            db.execute_unprepared("SELECT kid FROM cove_statement_keys")
                .await
                .is_err()
        );

        migrate_database_up(&db, 1).await.unwrap();
        assert!(applied(&db, "m00098_cove_statement_keys").await);
        assert!(!applied(&db, "m00099_cove_approval_sso_stamp").await);
        let insert = |kid: &str, slot: &str| {
            Statement::from_string(
                db.get_database_backend(),
                format!(
                    "INSERT INTO cove_statement_keys (kid, public_key, secret_key, slot, created_at) \
                     VALUES ('{kid}', 'p', 's', '{slot}', '2026-01-01T00:00:00Z')"
                ),
            )
        };
        db.execute_raw(insert("a", "active")).await.unwrap();
        db.execute_raw(insert("b", "next")).await.unwrap();
        // At most one row per slot.
        assert!(db.execute_raw(insert("c", "active")).await.is_err());
    }

    /// The migrations this fork adds, in the order it added them. A database
    /// made by the v0.30.2 line recorded them as applied, by these names, after
    /// upstream's m00001 to m00094.
    const FORK_MIGRATIONS: [&str; 13] = [
        "m00040_credentials_public_key_user_id_index",
        "m00041_credentials_public_key_last_sso_at",
        "m00042_credentials_certificate_last_sso_at",
        "m00059_sso_auto_redirect",
        "m00080_cove_lp_ip_exempt_cidrs",
        "m00089_cove_open_session_indexes",
        "m00090_cove_pending_session_closes",
        "m00095_cove_pending_user_closes",
        "m00096_cove_http_handoffs",
        "m00097_cove_http_sso_stamps",
        "m00098_cove_statement_keys",
        "m00099_cove_approval_sso_stamp",
        "m00100_cove_target_creator",
    ];

    /// How many of [`FORK_MIGRATIONS`] a cove.33 database has.
    const APPLIED_IN_COVE33: usize = 11;

    /// Table, column, index and view definitions, order-independent: a column
    /// added later sits last in a table, which is not a difference.
    async fn normalized_schema(db: &sea_orm::DatabaseConnection) -> Vec<String> {
        use sea_orm::{ConnectionTrait, Statement};

        let backend = db.get_database_backend();
        let mut out = Vec::new();
        let objects = db
            .query_all_raw(Statement::from_string(
                backend,
                "SELECT type, name, tbl_name, sql FROM sqlite_master \
                 WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
            ))
            .await
            .unwrap();
        for row in objects {
            let kind: String = row.try_get("", "type").unwrap();
            let name: String = row.try_get("", "name").unwrap();
            if kind == "table" {
                let columns = db
                    .query_all_raw(Statement::from_string(
                        backend,
                        format!("SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info('{name}')"),
                    ))
                    .await
                    .unwrap();
                let mut columns: Vec<String> = columns
                    .iter()
                    .map(|c| {
                        format!(
                            "{}|{}|{}|{:?}|{}",
                            c.try_get::<String>("", "name").unwrap(),
                            c.try_get::<String>("", "type").unwrap(),
                            c.try_get::<i32>("", "notnull").unwrap(),
                            c.try_get::<Option<String>>("", "dflt_value").unwrap(),
                            c.try_get::<i32>("", "pk").unwrap(),
                        )
                    })
                    .collect();
                columns.sort();
                out.push(format!("table {name}: {}", columns.join(", ")));
            } else {
                let sql: Option<String> = row.try_get("", "sql").unwrap();
                out.push(format!("{kind} {name}: {sql:?}"));
            }
        }
        out
    }

    /// A database with upstream's first 94 migrations, then `applied_later`,
    /// in that order, whatever their place in the list.
    async fn database_with(applied_later: &[&str]) -> sea_orm::DatabaseConnection {
        use sea_orm::{ConnectionTrait, Statement};
        use sea_orm_migration::SchemaManager;

        let db = Database::connect("sqlite::memory:").await.unwrap();
        super::migrate_up_to(&db, FORK_MIGRATIONS[0]).await;
        let migrations = super::Migrator::migrations();
        for name in applied_later {
            let migration = migrations.iter().find(|m| m.name() == *name).unwrap();
            migration.up(&SchemaManager::new(&db)).await.unwrap();
            db.execute_raw(Statement::from_sql_and_values(
                db.get_database_backend(),
                "INSERT INTO seaql_migrations (version, applied_at) VALUES (?, 0)",
                [(*name).into()],
            ))
            .await
            .unwrap();
        }
        db
    }

    /// Builds a database the way the v0.30.2 line did (upstream's first 94
    /// migrations, then `applied_later`, in that order), upgrades it, and
    /// checks that only the migrations it lacks run, once, and that it ends
    /// with a fresh database's schema.
    async fn assert_upgrades_to_the_fresh_schema(applied_later: &[&str]) {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let names = names();
        let after_m00094 = names.iter().position(|n| n == FORK_MIGRATIONS[0]).unwrap();

        let fresh = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&fresh).await.unwrap();

        let old = database_with(applied_later).await;
        let pending: Vec<String> = super::Migrator::get_pending_migrations(&old)
            .await
            .unwrap()
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        let expected: Vec<String> = names[after_m00094..]
            .iter()
            .filter(|name| !applied_later.contains(&name.as_str()))
            .cloned()
            .collect();
        assert_eq!(pending, expected);

        migrate_database(&old).await.unwrap();
        assert!(!super::has_pending_migrations(&old).await.unwrap());

        let rows = old
            .query_all_raw(Statement::from_string(
                old.get_database_backend(),
                "SELECT version FROM seaql_migrations",
            ))
            .await
            .unwrap();
        assert_eq!(rows.len(), names.len());
        let schema = normalized_schema(&fresh).await;
        for table in ["targets", "users"] {
            assert!(
                schema
                    .iter()
                    .any(|l| l.starts_with(&format!("table {table}:"))
                        && l.contains("creator_user_id|")),
                "{table}"
            );
        }
        assert!(
            schema
                .iter()
                .any(|l| l.starts_with("table cove_statement_keys"))
        );
        assert_eq!(normalized_schema(&old).await, schema);
    }

    /// A cove.33 database lacks the fork migrations added since: they run
    /// before the upstream ones it lacks.
    #[tokio::test]
    async fn a_cove33_database_upgrades_to_the_fresh_schema() {
        assert_upgrades_to_the_fresh_schema(&FORK_MIGRATIONS[..APPLIED_IN_COVE33]).await;
    }

    /// The last databases of the v0.30.2 line have every fork migration, and
    /// upstream's m00104, which that line took early and applied last.
    #[tokio::test]
    async fn a_last_v0302_database_upgrades_to_the_fresh_schema() {
        let mut applied_later = FORK_MIGRATIONS.to_vec();
        applied_later.push("m00104_ticket_origin");
        assert_upgrades_to_the_fresh_schema(&applied_later).await;
    }

    /// The fork migrations that stand after upstream's: new ones, so a
    /// rollback to the previous release reverts them with those.
    const FORK_LATER: [&str; 2] = [
        "m00112_cove_http_signed_in",
        "m00113_cove_session_opened_from",
    ];

    /// An upstream v0.32.0 database has no fork migration: all of them run, and
    /// nothing else, although upstream's later ones are already applied.
    #[tokio::test]
    async fn an_upstream_v0320_database_upgrades_to_the_fresh_schema() {
        set_config_migration_values(ConfigMigrationValues::default());
        let names = names();
        let after_m00094 = names.iter().position(|n| n == FORK_MIGRATIONS[0]).unwrap();
        let mut upstream_later: Vec<&str> = names[after_m00094..]
            .iter()
            .map(String::as_str)
            .filter(|name| !FORK_MIGRATIONS.contains(name) && !FORK_LATER.contains(name))
            .collect();
        // Upstream runs them in the order of their numbers.
        upstream_later.sort_unstable();
        assert_eq!(upstream_later.len(), 17);

        let fresh = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&fresh).await.unwrap();

        let upstream = database_with(&upstream_later).await;
        assert!(applied(&upstream, "m00111_post_quantum_services").await);
        let pending: Vec<String> = super::Migrator::get_pending_migrations(&upstream)
            .await
            .unwrap()
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        let mut fork = FORK_MIGRATIONS.to_vec();
        fork.extend(FORK_LATER);
        assert_eq!(pending, fork);

        migrate_database(&upstream).await.unwrap();
        assert_eq!(
            normalized_schema(&upstream).await,
            normalized_schema(&fresh).await
        );
    }

    /// m00089 must survive a crash between its two statements: on SQLite no
    /// transaction covers a migration, so a restart re-runs it with one index
    /// already present.
    #[tokio::test]
    async fn open_session_index_migration_reruns_cleanly() {
        use sea_orm::ConnectionTrait;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db.execute_unprepared(
            "DELETE FROM seaql_migrations WHERE version = 'm00089_cove_open_session_indexes'",
        )
        .await
        .unwrap();
        db.execute_unprepared("DROP INDEX idx_user_sessions_open_by_node")
            .await
            .unwrap();
        migrate_database(&db).await.unwrap();
        assert!(applied(&db, "m00089_cove_open_session_indexes").await);
    }

    /// The creator column comes with its own migration on a database that
    /// already ran the earlier ones, starts empty on existing rows, and is
    /// dropped again by the rollback without touching them.
    #[tokio::test]
    async fn target_creator_column_applies_and_rolls_back() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        migrate_database_down(&db, steps_through("m00100_cove_target_creator"))
            .await
            .unwrap();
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
            .query_one_raw(Statement::from_string(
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
            .query_one_raw(Statement::from_string(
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

        migrate_database_down(&db, steps_through("m00099_cove_approval_sso_stamp"))
            .await
            .unwrap();
        assert!(!applied(&db, "m00099_cove_approval_sso_stamp").await);
        assert!(
            db.execute_unprepared("SELECT resolved_sso_at FROM session_approval_requests")
                .await
                .is_err()
        );
    }

    /// The whole migration list of v0.30.2-cove.50, the release a rollback goes
    /// back to. Written out, not derived: that release refuses to start on a
    /// database with any other set.
    const COVE50_MIGRATIONS: [&str; 108] = [
        "m00001_create_ticket",
        "m00002_create_session",
        "m00003_create_recording",
        "m00004_create_known_host",
        "m00005_create_log_entry",
        "m00006_add_session_protocol",
        "m00007_targets_and_roles",
        "m00008_users",
        "m00009_credential_models",
        "m00010_parameters",
        "m00011_rsa_key_algos",
        "m00012_add_openssh_public_key_label",
        "m00013_add_openssh_public_key_dates",
        "m00014_api_tokens",
        "m00015_fix_public_key_dates",
        "m00016_fix_public_key_length",
        "m00017_descriptions",
        "m00018_ticket_description",
        "m00019_rate_limits",
        "m00020_target_groups",
        "m00020_ldap_server",
        "m00021_user_ldap_link",
        "m00023_ldap_username_attribute",
        "m00024_ssh_key_attribute",
        "m00025_ldap_uuid_attribute",
        "m00025_ssh_client_auth",
        "m00027_ca",
        "m00028_certificate_credentials",
        "m00029_certificate_revocation",
        "m00030_add_recording_metadata",
        "m00031_minimize_password_login",
        "m00032_admin_roles",
        "m00033_add_log_target",
        "m00034_add_log_related_fields",
        "m00035_ticket_user_target_id",
        "m00036_user_role_expiry_history",
        "m00037_database_target_auth",
        "m00038_fix_target_auth_tags",
        "m00037_show_session_menu",
        "m00037_allowed_ip_range",
        "m00041_fix_user_role_assignment_dates",
        "m00042_database_target_auth_again",
        "m00043_unique_usernames",
        "m00044_ticket_requests",
        "m00045_role_default_flag",
        "m00046_max_api_token_duration",
        "m00047_record_scp",
        "m00048_target_click_action",
        "m00049_text_columns",
        "m00050_password_policy",
        "m00051_tutorial_dismissed",
        "m00052_log_text_column",
        "m00053_login_protection",
        "m00054_login_protection_params",
        "m00055_ssh_banner",
        "m00056_web_ssh_enabled",
        "m00057_password_login_mode",
        "m00058_analytics",
        "m00059_web_auth_max_age",
        "m00060_recording_generation",
        "m00061_rename_web_ssh_enabled",
        "m00062_web_approval_grace_period",
        "m00063_recordings_storage",
        "m00064_cluster",
        "m00065_authorization_indexes",
        "m00066_cluster_token",
        "m00067_node_tls_pin",
        "m00068_rename_ssh_banner",
        "m00069_ssh_client_keys",
        "m00070_http_sessions",
        "m00071_ssh_host_key_verification",
        "m00072_session_node_id_not_null",
        "m00073_redact_session_target_snapshots",
        "m00074_encryption_key_rotation",
        "m00075_hash_ticket_and_api_token_secrets",
        "m00076_open_targets_in_new_tab",
        "m00077_session_user_target_id",
        "m00078_assignment_composite_pks",
        "m00079_unique_target_and_group_names",
        "m00080_user_and_target_sessions",
        "m00081_http_session_user_session_id",
        "m00082_target_session_columns",
        "m00083_record_desktop_keyboard_input",
        "m00084_mfa_enforcement",
        "m00085_default_credential_policy",
        "m00086_jit_session_approval",
        "m00087_drop_null_target_options",
        "m00088_ssh_host_keys",
        "m00089_secret_backends",
        "m00090_logo",
        "m00091_drop_cluster_token",
        "m00092_http_session_sso_identity",
        "m00093_log_session_id_nullable",
        "m00094_unique_role_names",
        "m00040_credentials_public_key_user_id_index",
        "m00041_credentials_public_key_last_sso_at",
        "m00042_credentials_certificate_last_sso_at",
        "m00059_sso_auto_redirect",
        "m00080_cove_lp_ip_exempt_cidrs",
        "m00089_cove_open_session_indexes",
        "m00090_cove_pending_session_closes",
        "m00095_cove_pending_user_closes",
        "m00096_cove_http_handoffs",
        "m00097_cove_http_sso_stamps",
        "m00098_cove_statement_keys",
        "m00099_cove_approval_sso_stamp",
        "m00100_cove_target_creator",
        "m00104_ticket_origin",
    ];

    /// SeaORM reverts from the end of the list, so only what stands after the
    /// previous release's whole list can be reverted without touching its data.
    #[test]
    fn the_list_starts_with_the_previous_release_s() {
        let names = names();
        assert_eq!(names[..COVE50_MIGRATIONS.len()], COVE50_MIGRATIONS);
        // The count in docs/COVE.md, "Rolling back to the previous release".
        assert_eq!(names.len() - COVE50_MIGRATIONS.len(), 18);
    }

    /// Inserts a row with `values` (SQL literals), and an empty value in every
    /// other column that must have one.
    async fn insert_row(db: &sea_orm::DatabaseConnection, table: &str, values: &[(&str, &str)]) {
        use sea_orm::{ConnectionTrait, Statement};

        let mut columns: Vec<String> = values.iter().map(|(c, _)| format!("\"{c}\"")).collect();
        let mut literals: Vec<String> = values.iter().map(|(_, v)| (*v).to_owned()).collect();
        let required = db
            .query_all_raw(Statement::from_string(
                db.get_database_backend(),
                format!(
                    "SELECT name FROM pragma_table_info('{table}') \
                     WHERE \"notnull\" = 1 AND dflt_value IS NULL"
                ),
            ))
            .await
            .unwrap();
        for row in required {
            let name: String = row.try_get("", "name").unwrap();
            if !values.iter().any(|(c, _)| *c == name) {
                columns.push(format!("\"{name}\""));
                literals.push("''".into());
            }
        }
        db.execute_unprepared(&format!(
            "INSERT INTO \"{table}\" ({}) VALUES ({})",
            columns.join(", "),
            literals.join(", ")
        ))
        .await
        .unwrap();
    }

    /// Every value in the database, as `table.column=literal` lines, one line
    /// per row, whatever the order of rows and columns.
    async fn all_rows(db: &sea_orm::DatabaseConnection) -> Vec<String> {
        use sea_orm::{ConnectionTrait, Statement};

        let backend = db.get_database_backend();
        let columns = db
            .query_all_raw(Statement::from_string(
                backend,
                "SELECT m.name AS tbl, c.name AS col \
                 FROM sqlite_master m, pragma_table_info(m.name) c \
                 WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' ORDER BY m.name, c.name",
            ))
            .await
            .unwrap();
        let mut tables = std::collections::BTreeMap::<String, Vec<String>>::new();
        for row in columns {
            let table = row.try_get("", "tbl").unwrap();
            let column = row.try_get("", "col").unwrap();
            tables.entry(table).or_default().push(column);
        }
        let mut out = Vec::new();
        for (table, columns) in tables {
            let line = columns
                .iter()
                .map(|c| format!("'{table}.{c}=' || quote(\"{c}\")"))
                .collect::<Vec<_>>()
                .join(" || ' ' || ");
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    format!("SELECT {line} AS line FROM \"{table}\""),
                ))
                .await
                .unwrap();
            for row in rows {
                out.push(row.try_get("", "line").unwrap());
            }
        }
        out.sort();
        out
    }

    /// The rollback to the previous release: a v0.30.2-cove.50 database with a
    /// value in everything this fork added is upgraded, and reverting the new
    /// migrations gives it back, with no session deleted first.
    #[tokio::test]
    async fn rolling_back_to_the_previous_release_keeps_its_data() {
        use sea_orm::{ConnectionTrait, Statement};

        const USER: &str = "'00000000-0000-0000-0000-000000000001'";
        const OTHER: &str = "'00000000-0000-0000-0000-000000000002'";
        const STAMP: &str = "'2026-12-01 10:00:00+00:00'";

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let cove50 = u32::try_from(COVE50_MIGRATIONS.len()).unwrap();
        migrate_database_up(&db, cove50).await.unwrap();

        insert_row(
            &db,
            "users",
            &[
                ("id", USER),
                ("username", "'alice'"),
                ("creator_user_id", OTHER),
            ],
        )
        .await;
        insert_row(
            &db,
            "targets",
            &[
                ("id", USER),
                ("name", "'web'"),
                ("options", "'{}'"),
                ("creator_user_id", OTHER),
            ],
        )
        .await;
        for table in ["credentials_public_key", "credentials_certificate"] {
            insert_row(
                &db,
                table,
                &[("id", USER), ("user_id", USER), ("last_sso_at", STAMP)],
            )
            .await;
        }
        // m00105 rebuilds this table on SQLite.
        insert_row(
            &db,
            "credentials_sso",
            &[
                ("id", USER),
                ("user_id", USER),
                ("provider", "'idp'"),
                ("email", "'alice@example.com'"),
            ],
        )
        .await;
        insert_row(
            &db,
            "tickets",
            &[
                ("id", USER),
                ("user_id", USER),
                ("target_id", USER),
                ("origin", "'role_access'"),
            ],
        )
        .await;
        insert_row(
            &db,
            "session_approval_requests",
            &[("session_id", USER), ("resolved_sso_at", STAMP)],
        )
        .await;
        insert_row(
            &db,
            "http_sessions",
            &[("id", "'s1'"), ("data", "'{}'"), ("updated", STAMP)],
        )
        .await;
        insert_row(
            &db,
            "pending_session_closes",
            &[("user_session_id", USER), ("queued", STAMP)],
        )
        .await;
        insert_row(
            &db,
            "pending_user_closes",
            &[("user_id", USER), ("queued", STAMP)],
        )
        .await;
        insert_row(
            &db,
            "cove_http_handoffs",
            &[("challenge_hash", "'c1'"), ("last_sso_at", STAMP)],
        )
        .await;
        insert_row(
            &db,
            "cove_http_sso_stamps",
            &[("user_session_id", USER), ("last_sso_at", STAMP)],
        )
        .await;
        insert_row(
            &db,
            "cove_statement_keys",
            &[
                ("kid", "'k1'"),
                ("secret_key", "'secret'"),
                ("slot", "'active'"),
            ],
        )
        .await;
        let updated = db
            .execute_raw(Statement::from_string(
                db.get_database_backend(),
                "UPDATE parameters SET sso_auto_redirect = 1, \
                 lp_ip_exempt_cidrs = '[\"192.0.2.0/24\"]'",
            ))
            .await
            .unwrap();
        assert_eq!(updated.rows_affected(), 1);

        let rows_before = all_rows(&db).await;
        let schema_before = normalized_schema(&db).await;
        // Each value is there to be lost.
        for value in [
            format!("users.creator_user_id={OTHER}"),
            format!("targets.creator_user_id={OTHER}"),
            format!("credentials_public_key.last_sso_at={STAMP}"),
            format!("credentials_certificate.last_sso_at={STAMP}"),
            format!("session_approval_requests.resolved_sso_at={STAMP}"),
            format!("pending_session_closes.user_session_id={USER}"),
            format!("pending_user_closes.user_id={USER}"),
            "tickets.origin='role_access'".into(),
            "http_sessions.id='s1'".into(),
            "cove_http_handoffs.challenge_hash='c1'".into(),
            format!("cove_http_sso_stamps.last_sso_at={STAMP}"),
            "cove_statement_keys.secret_key='secret'".into(),
            "parameters.sso_auto_redirect=1".into(),
            "parameters.lp_ip_exempt_cidrs='[\"192.0.2.0/24\"]'".into(),
        ] {
            assert!(
                rows_before.iter().any(|row| row.contains(&value)),
                "{value}"
            );
        }

        migrate_database(&db).await.unwrap();
        assert!(applied(&db, "m00111_post_quantum_services").await);
        assert_ne!(normalized_schema(&db).await, schema_before);

        // A credential the previous release cannot use: it goes with the
        // rollback, so the rows compared below do not have it.
        insert_row(
            &db,
            "credentials_sso",
            &[
                ("id", OTHER),
                ("user_id", USER),
                ("provider", "'idp'"),
                ("subject", "'subject-only'"),
            ],
        )
        .await;

        let added = u32::try_from(names().len()).unwrap() - cove50;
        migrate_database_down(&db, added).await.unwrap();

        // `seaql_migrations` is among the tables compared.
        assert_eq!(all_rows(&db).await, rows_before);
        let mut recorded: Vec<String> = db
            .query_all_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT version FROM seaql_migrations",
            ))
            .await
            .unwrap()
            .iter()
            .map(|row| row.try_get("", "version").unwrap())
            .collect();
        recorded.sort_unstable();
        let mut expected = COVE50_MIGRATIONS.to_vec();
        expected.sort_unstable();
        assert_eq!(recorded, expected);

        // SQLite cannot add NOT NULL to a column in place, so m00105 leaves
        // `credentials_sso.email` nullable there. It deletes the rows with a
        // NULL, which is all the previous release needs. Nothing else differs.
        let expected: Vec<String> = schema_before
            .iter()
            .map(|line| {
                if line.starts_with("table credentials_sso:") {
                    let nullable = line.replace("email|varchar|1|", "email|varchar|0|");
                    assert_ne!(&nullable, line);
                    nullable
                } else {
                    line.clone()
                }
            })
            .collect();
        assert_eq!(normalized_schema(&db).await, expected);
    }

    /// The sign-in-time migration adds `signed_in_at` to `http_sessions` and
    /// `cove_http_handoffs`, gives a stored session that names a user session
    /// that session's start, and drops both columns again.
    #[tokio::test]
    async fn signed_in_at_columns_are_backfilled_and_dropped() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        migrate_database_down(&db, steps_through("m00112_cove_http_signed_in"))
            .await
            .unwrap();
        assert!(!applied(&db, "m00112_cove_http_signed_in").await);

        db.execute_unprepared(
            "INSERT INTO user_sessions (id, remote_address, started, protocol) \
             VALUES ('00000000-0000-0000-0000-0000000000b1', '', \
             '2026-01-01 00:00:00+00:00', 'HTTP')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO http_sessions (id, data, updated, user_session_id) VALUES \
             ('signed', '{}', '2026-01-02 00:00:00+00:00', '00000000-0000-0000-0000-0000000000b1'), \
             ('anonymous', '{}', '2026-01-02 00:00:00+00:00', NULL)",
        )
        .await
        .unwrap();

        migrate_database_up(&db, 1).await.unwrap();
        assert!(applied(&db, "m00112_cove_http_signed_in").await);
        let signed_in_at = |id: &str| {
            let db = &db;
            let query = format!("SELECT signed_in_at FROM http_sessions WHERE id = '{id}'");
            async move {
                db.query_one_raw(Statement::from_string(db.get_database_backend(), query))
                    .await
                    .unwrap()
                    .unwrap()
                    .try_get_by_index::<Option<String>>(0)
                    .unwrap()
            }
        };
        assert_eq!(
            signed_in_at("signed").await.as_deref(),
            Some("2026-01-01 00:00:00+00:00")
        );
        assert_eq!(signed_in_at("anonymous").await, None);
        db.execute_unprepared("SELECT signed_in_at FROM cove_http_handoffs")
            .await
            .unwrap();

        migrate_database_down(&db, 1).await.unwrap();
        for table in ["http_sessions", "cove_http_handoffs"] {
            assert!(
                db.execute_unprepared(&format!("SELECT signed_in_at FROM {table}"))
                    .await
                    .is_err()
            );
        }
    }

    /// The columns for the browser session a session was opened from and for its close
    /// start empty on existing rows, and the rollback drops them and leaves the rows. A start after
    /// a crash between the statements goes on with what is missing.
    #[tokio::test]
    async fn opened_from_column_applies_again_and_rolls_back() {
        use sea_orm::{ConnectionTrait, Statement};

        const NAME: &str = "m00113_cove_session_opened_from";
        const INDEX: &str = "idx_user_sessions_open_by_opened_from";

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        migrate_database_down(&db, steps_through(NAME))
            .await
            .unwrap();
        let without = normalized_schema(&db).await;
        db.execute_unprepared(
            "INSERT INTO user_sessions (id, remote_address, started, protocol) \
             VALUES ('00000000-0000-0000-0000-0000000000b1', '', \
             '2026-01-01 00:00:00+00:00', 'SSH')",
        )
        .await
        .unwrap();
        let row = async |columns: &str| {
            db.query_one_raw(Statement::from_string(
                db.get_database_backend(),
                format!("SELECT {columns} FROM user_sessions"),
            ))
            .await
        };

        migrate_database_up(&db, 1).await.unwrap();
        let with = normalized_schema(&db).await;
        assert!(with.iter().any(|line| line.contains(INDEX)), "{with:?}");
        let added = row("opened_from, closed").await.unwrap().unwrap();
        assert_eq!(added.try_get_by_index::<Option<String>>(0).unwrap(), None);
        assert_eq!(added.try_get_by_index::<Option<bool>>(1).unwrap(), None);

        // What a crash after the last statement leaves, after the second and after the
        // first. Then with the second column only.
        let drop_index = format!("DROP INDEX {INDEX}");
        let drop = ["opened_from", "closed"]
            .map(|column| format!("ALTER TABLE user_sessions DROP COLUMN {column}"));
        for dropped in [
            vec![],
            vec![&drop_index],
            vec![&drop_index, &drop[1]],
            vec![&drop_index, &drop[0]],
        ] {
            db.execute_unprepared(&format!(
                "DELETE FROM seaql_migrations WHERE version = '{NAME}'"
            ))
            .await
            .unwrap();
            for sql in dropped {
                db.execute_unprepared(sql).await.unwrap();
            }
            migrate_database(&db).await.unwrap();
            assert!(applied(&db, NAME).await);
            assert_eq!(normalized_schema(&db).await, with);
        }

        // The same on the way back: broken off before the first statement, and after each.
        for done in 0..=3 {
            for sql in [&drop_index, &drop[1], &drop[0]].into_iter().take(done) {
                db.execute_unprepared(sql).await.unwrap();
            }
            migrate_database_down(&db, 1)
                .await
                .unwrap_or_else(|error| panic!("after {done} statements: {error}"));
            assert!(!applied(&db, NAME).await);
            assert_eq!(normalized_schema(&db).await, without);
            assert!(row("opened_from").await.is_err());
            assert!(row("closed").await.is_err());
            assert!(row("id").await.unwrap().is_some());
            migrate_database_up(&db, 1).await.unwrap();
        }
    }

    /// The same on an empty PostgreSQL or MySQL database.
    #[tokio::test]
    #[ignore = "needs a server: set WARPGATE_TEST_DATABASE_URL, enable the feature postgres or mysql"]
    async fn opened_from_column_applies_again_and_rolls_back_on_a_server() {
        use sea_orm::{ConnectionTrait, DbBackend, Statement};

        const NAME: &str = "m00113_cove_session_opened_from";
        const INDEX: &str = "idx_user_sessions_open_by_opened_from";

        set_config_migration_values(ConfigMigrationValues::default());
        let url = std::env::var("WARPGATE_TEST_DATABASE_URL").unwrap();
        let db = Database::connect(url).await.unwrap();
        let backend = db.get_database_backend();
        let (schema, drop_index) = match backend {
            DbBackend::MySql => ("DATABASE()", format!("DROP INDEX {INDEX} ON user_sessions")),
            _ => ("CURRENT_SCHEMA()", format!("DROP INDEX {INDEX}")),
        };
        // Whether the columns and the index are there.
        let parts = async || {
            let mut found = [false; 3];
            let index = if backend == DbBackend::MySql {
                format!(
                    "SELECT 1 FROM information_schema.statistics \
                     WHERE table_schema = {schema} AND index_name = '{INDEX}' LIMIT 1"
                )
            } else {
                format!(
                    "SELECT 1 FROM pg_indexes \
                     WHERE schemaname = {schema} AND indexname = '{INDEX}'"
                )
            };
            let [opened_from, closed] = ["opened_from", "closed"].map(|column| {
                format!(
                    "SELECT 1 FROM information_schema.columns WHERE table_schema = {schema} \
                     AND table_name = 'user_sessions' AND column_name = '{column}'"
                )
            });
            for (found, sql) in found.iter_mut().zip([opened_from, closed, index]) {
                *found = db
                    .query_one_raw(Statement::from_string(backend, sql))
                    .await
                    .unwrap()
                    .is_some();
            }
            found
        };

        migrate_database(&db).await.unwrap();
        assert_eq!(parts().await, [true; 3]);
        let drop_opened_from = "ALTER TABLE user_sessions DROP COLUMN opened_from";
        let drop_closed = "ALTER TABLE user_sessions DROP COLUMN closed";
        for dropped in [
            vec![],
            vec![drop_index.as_str()],
            vec![drop_index.as_str(), drop_closed],
            vec![drop_index.as_str(), drop_opened_from],
            vec![drop_index.as_str(), drop_opened_from, drop_closed],
        ] {
            db.execute_unprepared(&format!(
                "DELETE FROM seaql_migrations WHERE version = '{NAME}'"
            ))
            .await
            .unwrap();
            for sql in dropped {
                db.execute_unprepared(sql).await.unwrap();
            }
            migrate_database(&db).await.unwrap();
            assert_eq!(parts().await, [true; 3]);
        }

        for done in 0..=3 {
            for sql in [drop_index.as_str(), drop_closed, drop_opened_from]
                .into_iter()
                .take(done)
            {
                db.execute_unprepared(sql).await.unwrap();
            }
            migrate_database_down(&db, steps_through(NAME))
                .await
                .unwrap();
            assert_eq!(parts().await, [false; 3]);
            migrate_database(&db).await.unwrap();
            assert_eq!(parts().await, [true; 3]);
        }
    }
}
