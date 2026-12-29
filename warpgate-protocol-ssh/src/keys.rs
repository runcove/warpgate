use std::path::{Path, PathBuf};

use russh::keys::{Algorithm, HashAlg, PrivateKey, decode_secret_key, load_secret_key};
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter};
use tracing::*;
use warpgate_common::helpers::rng::get_crypto_rng;
use warpgate_common::{
    MaybeSecretRef, SecretRef, SecretResolver, SshClientKeyId, SshHostKeyKind, StoredSecret,
    WarpgateError, private_key_openssh, public_key_line,
};
use warpgate_core::resources::ssh_client_keys::{self, KeyMaterial, SshClientKeyDataRequest};
use warpgate_core::resources::{Actor, ResourceError};
use warpgate_db_entities::{Parameters, SshClientKey, begin_secret_write, may_store_new_secrets};

fn host_key_file(keys_path: &Path, kind: SshHostKeyKind) -> PathBuf {
    keys_path.join(format!("host-{}", kind.name()))
}

pub fn any_host_key_files_present(keys_path: &Path) -> bool {
    SshHostKeyKind::ALL
        .iter()
        .any(|&kind| host_key_file(keys_path, kind).exists())
}

/// Imports or generates the host keys that are missing. Stores nothing if the
/// encryption key does not match the stored secrets.
pub async fn ensure_host_keys(
    db: &DatabaseConnection,
    keys_path: &Path,
) -> Result<(), WarpgateError> {
    if !may_store_new_secrets(db).await? {
        return Ok(());
    }
    let row = Parameters::Entity::get(db).await?;
    for kind in SshHostKeyKind::ALL {
        let stored = row.ssh_host_key(kind);
        let column = Parameters::Column::ssh_host_key(kind);
        let file = host_key_file(keys_path, kind);
        let private_key = if file.exists() {
            let private_key = std::fs::read_to_string(&file)?;
            if stored
                .reveal()
                .is_ok_and(|stored| stored.expose_secret() == &private_key)
            {
                continue;
            }
            info!("Importing SSH host key from {file:?} into the database");
            private_key
        } else if stored
            .reveal()
            .is_ok_and(|stored| stored.expose_secret().is_empty())
        {
            info!("Generating SSH host key ({kind:?})");
            kind.generate_openssh()?
        } else {
            continue;
        };
        let Some(txn) = begin_secret_write(db).await? else {
            return Ok(());
        };
        // CAS write to prevent race between nodes at cluster boot
        Parameters::Entity::update_many()
            .col_expr(column, Expr::value(StoredSecret::encrypted(private_key)?))
            .filter(column.eq(stored.clone()))
            .exec(&txn)
            .await?;
        txn.commit().await?;
    }
    Ok(())
}

/// The host keys stored in the parameters row. A kind that is not generated
/// yet is left out; one that cannot be read is an error.
pub async fn load_host_keys(db: &DatabaseConnection) -> Result<Vec<PrivateKey>, WarpgateError> {
    let row = Parameters::Entity::get(db).await?;
    let mut keys = vec![];
    for kind in SshHostKeyKind::ALL {
        let private_key = row.ssh_host_key(kind).reveal()?;
        if !private_key.expose_secret().is_empty() {
            keys.push(decode_secret_key(private_key.expose_secret(), None)?);
        }
    }
    if keys.is_empty() {
        return Err(WarpgateError::InconsistentState(
            "there is no SSH host key".into(),
        ));
    }
    Ok(keys)
}

/// One-time migration of the on-disk SSH client keys in `keys_path` into the DB, generating
/// fresh ones on brand-new installs. Runs only while the key table is empty,
/// so keys later deleted through the admin API don't resurrect from disk.
/// Call at startup.
pub async fn ensure_client_keys(
    db: &DatabaseConnection,
    keys_path: &Path,
) -> Result<(), WarpgateError> {
    if SshClientKey::Entity::find().one(db).await?.is_some() {
        return fill_pending_client_keys(db).await;
    }
    if !may_store_new_secrets(db).await? {
        return Ok(());
    }

    let mut keys = vec![];
    for name in ["client-ed25519", "client-rsa"] {
        let file = keys_path.join(name);
        if file.exists() {
            info!("Importing SSH client key {name} from {file:?} into the database");
            keys.push((name, load_secret_key(&file, None)?));
        }
    }
    if keys.is_empty() {
        for (algo, label) in [
            (Algorithm::Ed25519, "client-ed25519"),
            (
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                "client-rsa",
            ),
            (Algorithm::MlDsa44Ed25519, "client-mldsa44-ed25519"),
        ] {
            keys.push((label, generate_client_key(algo)?));
        }
    }

    let Some(txn) = begin_secret_write(db).await? else {
        return Ok(());
    };
    // Another node may have stored its keys in the meantime
    if SshClientKey::Entity::find().one(&txn).await?.is_some() {
        return Ok(());
    }
    for (label, key) in &keys {
        match store_bootstrap_key(&txn, label, key).await {
            Ok(()) | Err(ResourceError::KeyTaken) => {}
            Err(error) => return Err(error.into()),
        }
    }
    txn.commit().await?;
    Ok(())
}

fn generate_client_key(algo: Algorithm) -> Result<PrivateKey, WarpgateError> {
    info!("Generating SSH client key ({algo:?})");
    Ok(PrivateKey::random(&mut get_crypto_rng(), algo).map_err(russh::keys::Error::from)?)
}

/// Generates the post-quantum key whose row a migration left empty because the
/// encryption key did not match the stored secrets then.
async fn fill_pending_client_keys(db: &DatabaseConnection) -> Result<(), WarpgateError> {
    let pending = SshClientKey::Entity::find()
        .filter(SshClientKey::Column::PublicKey.eq(""))
        .all(db)
        .await?;
    if pending.is_empty() || !may_store_new_secrets(db).await? {
        return Ok(());
    }
    for row in pending {
        let key = generate_client_key(Algorithm::MlDsa44Ed25519)?;
        let secret_key = StoredSecret::encrypted(private_key_openssh(&key)?)?;
        let Some(txn) = begin_secret_write(db).await? else {
            return Ok(());
        };
        // Only while it is still empty: another node may have filled it
        SshClientKey::Entity::update_many()
            .col_expr(SshClientKey::Column::SecretKey, Expr::value(secret_key))
            .col_expr(
                SshClientKey::Column::PublicKey,
                Expr::value(public_key_line(&key)?),
            )
            .filter(SshClientKey::Column::Id.eq(row.id))
            .filter(SshClientKey::Column::PublicKey.eq(""))
            .exec(&txn)
            .await?;
        txn.commit().await?;
    }
    Ok(())
}

/// Bootstrap keys are stored as default, so a target with no specific key
/// selected is offered all of them
async fn store_bootstrap_key<C: ConnectionTrait>(
    db: &C,
    label: &str,
    key: &PrivateKey,
) -> Result<(), ResourceError> {
    let data = SshClientKeyDataRequest {
        label: label.into(),
        is_default: true,
    };
    ssh_client_keys::create(db, Actor::Admin, &data, KeyMaterial::inline(key)?)
        .await?
        .skip_audit();
    Ok(())
}

/// The stored keys to offer a target that authenticates without a specific key
/// selected: the default-flagged ones, or — if none are flagged — every key, so
/// clearing every default never locks targets out.
async fn default_client_keys(
    db: &DatabaseConnection,
) -> Result<Vec<SshClientKey::Model>, WarpgateError> {
    let defaults = SshClientKey::Entity::find_default().all(db).await?;
    if defaults.is_empty() {
        Ok(SshClientKey::Entity::find_ordered().all(db).await?)
    } else {
        Ok(defaults)
    }
}

/// The private keys to try against a target: the specific chosen key, or the
/// default set. A chosen key that no longer exists falls back to the default
/// set (e.g. after the key was deleted, or on a node that hasn't synced it).
pub async fn load_client_keys(
    db: &DatabaseConnection,
    key_id: Option<SshClientKeyId>,
    secret_backend: &dyn SecretResolver,
) -> Result<Vec<PrivateKey>, WarpgateError> {
    let models = match key_id {
        Some(id) => {
            if let Some(model) = SshClientKey::Entity::find_by_id(id).one(db).await? {
                vec![model]
            } else {
                warn!("SSH client key {id} chosen for the target does not exist; using defaults");
                default_client_keys(db).await?
            }
        }
        None => default_client_keys(db).await?,
    };
    let mut keys = Vec::with_capacity(models.len());
    for m in &models {
        let key = match &m.secret_key {
            MaybeSecretRef::Reference(reference) => {
                load_and_sync_referenced_client_key(db, m, reference, secret_backend).await
            }
            stored => stored
                .resolve(secret_backend)
                .await
                .and_then(|private_key| Ok(decode_secret_key(private_key.expose_secret(), None)?)),
        };
        match key {
            Ok(key) => keys.push(key),
            // A key the admin picked for this target must work or the attempt
            // fails; an unusable key in the default set just isn't offered, so
            // one backend outage doesn't take every stored key with it.
            Err(error) if key_id.is_none() => {
                warn!(label = %m.label, %error, "Skipping SSH client key that could not be loaded");
            }
            Err(error) => return Err(error),
        }
    }
    Ok(keys)
}

/// Resolves a reference row's key, and syncs the stored public key with what the
/// backend currently holds so the admin UI and `client-keys` show the key targets
/// actually see after a rotation in the backend.
async fn load_and_sync_referenced_client_key(
    db: &DatabaseConnection,
    model: &SshClientKey::Model,
    reference: &SecretRef,
    secret_backend: &dyn SecretResolver,
) -> Result<PrivateKey, WarpgateError> {
    let value = secret_backend.resolve(reference).await?;
    let key = decode_secret_key(value.expose_secret(), None)?;
    let public_key = public_key_line(&key)?;
    if public_key != model.public_key {
        info!(label = %model.label, "SSH client key was rotated in its secret backend; updating its public key");
        ssh_client_keys::refresh_public_key(db, model.id, public_key).await?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use russh::keys::Algorithm;
    use sea_orm::sea_query::Expr;
    use sea_orm::{
        ActiveModelTrait, ColumnTrait, Database, DatabaseConnection, EntityTrait, QueryFilter, Set,
    };
    use warpgate_common::{MaybeSecretRef, SshHostKeyKind, StoredSecret, TargetId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::{Parameters, SshClientKey, StatementKey, Target};
    use warpgate_db_migrations::migrate_database;

    use super::{ensure_client_keys, ensure_host_keys, load_host_keys};

    async fn test_db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    #[tokio::test]
    async fn an_install_missing_one_host_key_gets_it_and_keeps_the_others() {
        let db = test_db().await;
        let existing = StoredSecret::from(SshHostKeyKind::Ed25519.generate_openssh().unwrap());
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::SshHostKeyEd25519,
                Expr::value(existing.clone()),
            )
            .col_expr(
                Parameters::Column::SshHostKeyRsa,
                Expr::value(existing.clone()),
            )
            .exec(&db)
            .await
            .unwrap();

        ensure_host_keys(&db, Path::new("/nonexistent"))
            .await
            .unwrap();

        let row = Parameters::Entity::get(&db).await.unwrap();
        assert_eq!(row.ssh_host_key_ed25519, existing);
        assert_eq!(row.ssh_host_key_rsa, existing);
        let algorithms: Vec<_> = load_host_keys(&db)
            .await
            .unwrap()
            .iter()
            .map(|key| key.algorithm())
            .collect();
        assert_eq!(
            algorithms,
            [
                Algorithm::Ed25519,
                Algorithm::Ed25519,
                Algorithm::MlDsa44Ed25519
            ]
        );
    }

    const UNREADABLE: &str = "wgenc:v1:abcdef12:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// Without an encryption key (the test process has none), an encrypted
    /// value of one sort stops the keys of every sort.
    #[tokio::test]
    async fn no_key_and_an_encrypted_host_key_store_nothing_new() {
        let db = test_db().await;
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::SshHostKeyEd25519,
                Expr::value(StoredSecret::from(UNREADABLE.to_owned())),
            )
            .exec(&db)
            .await
            .unwrap();

        ensure_host_keys(&db, Path::new("/nonexistent"))
            .await
            .unwrap();
        ensure_client_keys(&db, Path::new("/nonexistent"))
            .await
            .unwrap();

        let row = Parameters::Entity::get(&db).await.unwrap();
        assert_eq!(row.ssh_host_key_ed25519.stored_value(), UNREADABLE);
        assert_eq!(row.ssh_host_key_rsa.stored_value(), "");
        assert_eq!(row.ssh_host_key_mldsa44_ed25519.stored_value(), "");
        let client_keys = SshClientKey::Entity::find().all(&db).await.unwrap();
        assert!(client_keys.is_empty());
        assert!(load_host_keys(&db).await.is_err());
    }

    const STEP_DB: &str = "WARPGATE_TEST_START_STEPS_DB";

    async fn open(url: &str) -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect(url).await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    /// Not a test of its own: the secret-creating steps of a start, run by
    /// [`start_with`] in a process that has the key in its environment.
    #[tokio::test]
    async fn start_steps() {
        let Ok(url) = std::env::var(STEP_DB) else {
            return;
        };
        let db = open(&url).await;
        let no_files = Path::new("/nonexistent");
        ensure_host_keys(&db, no_files).await.unwrap();
        ensure_client_keys(&db, no_files).await.unwrap();
        warpgate_core::statement_keys::ensure_statement_key(&db)
            .await
            .unwrap();
        let _ = warpgate_core::backfill_credential_encryption(&db)
            .await
            .unwrap();
    }

    /// The keyring is read from the environment once per process, so each start
    /// is a process of its own.
    fn start_with(url: &str, key: Option<&str>) {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "keys::tests::start_steps"])
            .env(STEP_DB, url)
            .env_remove("WARPGATE_ENCRYPTION_KEY")
            .env_remove("WARPGATE_ENCRYPTION_KEY_OLD");
        if let Some(key) = key {
            command.env("WARPGATE_ENCRYPTION_KEY", key);
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}"
        );
    }

    type Stored = (Parameters::Model, Vec<SshClientKey::Model>, Vec<String>);

    async fn stored(db: &DatabaseConnection) -> Stored {
        (
            Parameters::Entity::get(db).await.unwrap(),
            SshClientKey::Entity::find_ordered().all(db).await.unwrap(),
            StatementKey::Entity::find()
                .all(db)
                .await
                .unwrap()
                .into_iter()
                .map(|key| key.secret_key.stored_value().to_owned())
                .collect(),
        )
    }

    #[tokio::test]
    async fn a_wrong_key_stores_nothing_and_the_right_one_creates_what_is_missing() {
        const WRONG: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}/db.sqlite3?mode=rwc", dir.path().display());
        let db = open(&url).await;
        start_with(&url, Some(KEY));

        // One host key and the statement key missing, one client key pending,
        // one host key in plain, and no record of the current key
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::EncryptionKeyFp,
                Expr::value(Option::<String>::None),
            )
            .col_expr(
                Parameters::Column::SshHostKeyMldsa44Ed25519,
                Expr::value(StoredSecret::default()),
            )
            .col_expr(
                Parameters::Column::SshHostKeyRsa,
                Expr::value(StoredSecret::from(
                    SshHostKeyKind::Ed25519.generate_openssh().unwrap(),
                )),
            )
            .exec(&db)
            .await
            .unwrap();
        SshClientKey::Entity::update_many()
            .col_expr(
                SshClientKey::Column::SecretKey,
                Expr::value(StoredSecret::default()),
            )
            .col_expr(SshClientKey::Column::PublicKey, Expr::value(""))
            .filter(SshClientKey::Column::Label.eq("client-mldsa44-ed25519"))
            .exec(&db)
            .await
            .unwrap();
        StatementKey::Entity::delete_many().exec(&db).await.unwrap();

        let before = stored(&db).await;
        for key in [Some(WRONG), None] {
            start_with(&url, key);
            assert!(stored(&db).await == before, "something was stored");
        }

        start_with(&url, Some(KEY));
        let (row, client_keys, statement_keys) = stored(&db).await;
        let fingerprint = row.encryption_key_fp.clone().unwrap();
        let envelope = format!("wgenc:v1:{fingerprint}:");
        for kind in SshHostKeyKind::ALL {
            let value = row.ssh_host_key(kind).stored_value();
            assert!(value.starts_with(&envelope), "{kind:?}");
        }
        assert_eq!(row.ssh_host_key_ed25519, before.0.ssh_host_key_ed25519);
        assert_eq!(client_keys.len(), 3);
        for key in client_keys {
            let MaybeSecretRef::Inline(secret) = &key.secret_key else {
                panic!("expected an inline key");
            };
            assert!(secret.stored_value().starts_with(&envelope));
            assert!(!key.public_key.is_empty());
        }
        assert_eq!(statement_keys.len(), 1);
        assert!(statement_keys.iter().all(|key| key.starts_with(&envelope)));
    }

    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    async fn add_target(db: &DatabaseConnection, name: &str, password: &str) {
        Target::ActiveModel {
            id: Set(TargetId(uuid::Uuid::new_v4())),
            name: Set(name.into()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Ssh),
            options: Set(serde_json::json!({
                "ssh": {"host": "h", "auth": {"kind": "password", "password": password}}
            })),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn set_host_key(db: &DatabaseConnection, kind: SshHostKeyKind, value: &str) {
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::ssh_host_key(kind),
                Expr::value(StoredSecret::from(value.to_owned())),
            )
            .exec(db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_stale_target_password_under_the_right_key_stops_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}/db.sqlite3?mode=rwc", dir.path().display());
        let db = open(&url).await;
        start_with(&url, Some(KEY));
        add_target(&db, "stale", UNREADABLE).await;
        set_host_key(&db, SshHostKeyKind::Rsa, "").await;
        StatementKey::Entity::delete_many().exec(&db).await.unwrap();
        let targets = Target::Entity::find().all(&db).await.unwrap();

        start_with(&url, Some(KEY));

        let (row, _, statement_keys) = stored(&db).await;
        assert!(row.ssh_host_key_rsa.stored_value().starts_with("wgenc:v1:"));
        assert_eq!(statement_keys.len(), 1);
        assert!(Target::Entity::find().all(&db).await.unwrap() == targets);
    }

    #[tokio::test]
    async fn only_target_passwords_that_all_do_not_open_store_nothing_new() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}/db.sqlite3?mode=rwc", dir.path().display());
        let db = open(&url).await;
        add_target(&db, "one", UNREADABLE).await;
        add_target(&db, "two", UNREADABLE).await;

        let before = stored(&db).await;
        start_with(&url, Some(KEY));
        assert!(stored(&db).await == before, "something was stored");
    }

    #[tokio::test]
    async fn an_own_key_that_does_not_open_beside_a_readable_password_stores_nothing_new() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}/db.sqlite3?mode=rwc", dir.path().display());
        let db = open(&url).await;
        start_with(&url, Some(KEY));
        // Any value stored under the key will do as the password
        let row = Parameters::Entity::get(&db).await.unwrap();
        add_target(&db, "readable", row.ssh_host_key_ed25519.stored_value()).await;
        set_host_key(&db, SshHostKeyKind::Ed25519, UNREADABLE).await;
        set_host_key(&db, SshHostKeyKind::Rsa, "").await;
        StatementKey::Entity::delete_many().exec(&db).await.unwrap();

        let before = stored(&db).await;
        start_with(&url, Some(KEY));
        assert!(stored(&db).await == before, "something was stored");
    }
}
