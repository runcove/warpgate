/// The credential (re)encryption state machinery
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, DbErr, EntityTrait,
    PrimaryKeyTrait, QueryFilter, QuerySelect, Set, TryGetableMany,
};
use tracing::{error, info, warn};
use warpgate_common::encryption::{Keyring, env_keyring};
use warpgate_common::{
    SshHostKeyKind, StoredSecrets, TargetOptions, WarpgateError, emit_runtime_warning,
};
use warpgate_db_entities::Parameters::RecordingsStorageConfig;
use warpgate_db_entities::{
    Parameters, SecretBackend, SshClientKey, StatementKey, Target, begin_write,
    may_store_new_secrets,
};

use crate::cluster::alive_nodes;

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum BackfillOutcome {
    /// Nothing left for us to do for now (with the keys we have) - either all done or missing the key(s)
    Settled,
    /// Holding up since not all nodes have the new key yet, retry later
    AwaitingCluster,
}

/// Local state vs cluster state
enum Position {
    /// local key == cluster current key
    InSync,
    /// Cluster key is different -> we do not have the latest key yet
    Behind,
}

/// Bring stored credentials in line with the configured encryption key
pub async fn backfill_credential_encryption(
    db: &DatabaseConnection,
) -> Result<BackfillOutcome, WarpgateError> {
    let ring = env_keyring();
    let may_store = may_store_new_secrets(db).await?;
    let position = advance_key_state(db, ring, may_store).await?;

    let undecryptable = probe_undecryptable(db).await?;
    if !may_store {
        error!("{}", mismatch_message(&undecryptable, ring));
    } else if !undecryptable.is_empty() {
        error!(
            "Could not decrypt stored credentials for: {}",
            undecryptable.join(", ")
        );
    }
    report_undecryptable(&undecryptable, ring);

    if !may_store {
        return Ok(BackfillOutcome::Settled);
    }

    if matches!(position, Position::Behind) {
        // Can't do anything with these keys
        return Ok(BackfillOutcome::Settled);
    }

    let Some(current_fp) = ring.primary().map(|k| k.fingerprint().to_owned()) else {
        // No key, nothing to do
        return Ok(BackfillOutcome::Settled);
    };

    // Check for running nodes that do not have the latest keys yet
    let stragglers = alive_nodes(db)
        .await?
        .into_iter()
        .filter(|n| n.encryption_key_fingerprint.as_deref() != Some(current_fp.as_str()))
        .count();
    if stragglers > 0 {
        info!(
            "Delaying credential encryption: {stragglers} cluster node(s) do not have the current encryption key yet"
        );
        // See you later
        return Ok(BackfillOutcome::AwaitingCluster);
    }

    let rewritten = rewrite_all(db).await?;
    if rewritten > 0 {
        info!("(Re)encrypted {rewritten} credential(s) with the latest key");
    }

    // At this point key rotation is done
    if undecryptable.is_empty() {
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::RetiringKeyFp,
                Expr::value(Option::<String>::None),
            )
            .filter(Parameters::Column::EncryptionKeyFp.eq(current_fp))
            .filter(Parameters::Column::RetiringKeyFp.is_not_null())
            .exec(db)
            .await?;
    }

    Ok(BackfillOutcome::Settled)
}

/// Progress through key state machine
///
/// Given a new key C,
///
/// encryption_key_fp = A
/// retiring_key_fp = B
///
/// becomes
///
/// encryption_key_fp = C
/// retiring_key_fp = A
async fn advance_key_state(
    db: &DatabaseConnection,
    ring: &Keyring,
    may_store: bool,
) -> Result<Position, WarpgateError> {
    loop {
        let params = Parameters::Entity::get(db).await?;
        let current = params.encryption_key_fp;

        let Some(own) = ring.primary().map(|k| k.fingerprint()) else {
            return Ok(match current {
                None => Position::InSync,
                Some(current_fp) => {
                    emit_runtime_warning(format!(
                        "The cluster encrypts credentials with key {current_fp}, but WARPGATE_ENCRYPTION_KEY is not set on this node, so stored credentials cannot be used here."
                    ));
                    Position::Behind
                }
            });
        };

        match current.as_deref() {
            Some(current_fp) if current_fp == own => return Ok(Position::InSync),
            Some(current_fp) if !ring.contains(current_fp) => {
                emit_runtime_warning(format!(
                    "This node's encryption key ({own}) is not the cluster's current encryption key ({current_fp}). Stored credentials cannot be used on this node until its WARPGATE_ENCRYPTION_KEY is updated."
                ));
                return Ok(Position::Behind);
            }
            // cluster has no key yet or its current key is being retired
            _ => {}
        }

        // A key that does not match the stored secrets never becomes the cluster's
        if !may_store {
            return Ok(Position::Behind);
        }

        if cas_key_state(db, current.as_deref(), own).await? {
            if let Some(retiring) = &current {
                info!("Rotating the cluster encryption key: {retiring} -> {own}");
            } else {
                info!("Cluster encryption key set to {own}");
            }
            return Ok(Position::InSync);
        }

        // Another node has advanced the state first, recheck
    }
}

/// UPDATE parameters SET current = own, retiring = current WHERE current = <current>
async fn cas_key_state(
    db: &DatabaseConnection,
    current: Option<&str>,
    own: &str,
) -> Result<bool, WarpgateError> {
    let guard = match current {
        Some(fp) => Parameters::Column::EncryptionKeyFp.eq(fp),
        None => Parameters::Column::EncryptionKeyFp.is_null(),
    };
    let result = Parameters::Entity::update_many()
        .col_expr(
            Parameters::Column::EncryptionKeyFp,
            Expr::value(Some(own.to_owned())),
        )
        .col_expr(Parameters::Column::RetiringKeyFp, Expr::value(current))
        .filter(guard)
        .exec(db)
        .await?;

    // true when this node has won the race
    Ok(result.rows_affected > 0)
}

fn parsed_options(target: &Target::Model) -> Option<TargetOptions> {
    serde_json::from_value(target.options.clone())
        .map_err(|error| warn!(target = %target.name, %error, "Skipping a target with unreadable options"))
        .ok()
}

fn parsed_recordings_storage(parameters: &Parameters::Model) -> Option<RecordingsStorageConfig> {
    parameters
        .recordings_storage_config()
        .map_err(|error| warn!(%error, "Skipping unreadable recordings storage settings"))
        .ok()
}

/// Display names of the rows whose credentials cannot be decrypted
async fn probe_undecryptable(db: &DatabaseConnection) -> Result<Vec<String>, WarpgateError> {
    let mut undecryptable = vec![];

    for target in Target::Entity::find().all(db).await? {
        if parsed_options(&target).is_some_and(|mut options| !options.all_decryptable()) {
            undecryptable.push(format!("target `{}`", target.name));
        }
    }

    for key in SshClientKey::Entity::find().all(db).await? {
        if !key.secret_key.clone().all_decryptable() {
            undecryptable.push(format!("SSH client key `{}`", key.label));
        }
    }

    for backend in SecretBackend::Entity::find().all(db).await? {
        if !backend.auth.clone().all_decryptable() {
            undecryptable.push(format!("secret backend `{}`", backend.name));
        }
    }

    for key in StatementKey::Entity::find().all(db).await? {
        if key.secret_key.reveal().is_err() {
            undecryptable.push(format!("session statement key `{}`", key.kid));
        }
    }

    let parameters = Parameters::Entity::get(db).await?;
    for kind in SshHostKeyKind::ALL {
        if parameters.ssh_host_key(kind).reveal().is_err() {
            undecryptable.push(format!("SSH host key ({kind:?})"));
        }
    }
    if let Some(mut source) = parameters.gitops_source.clone()
        && !source.all_decryptable()
    {
        undecryptable.push("GitOps source password".into());
    }
    if let Some(secret) = &parameters.gitops_webhook_secret
        && secret.reveal().is_err()
    {
        undecryptable.push("GitOps webhook secret".into());
    }
    if parsed_recordings_storage(&parameters).is_some_and(|mut config| !config.all_decryptable()) {
        undecryptable.push("recordings storage".into());
    }

    Ok(undecryptable)
}

/// Says once, at startup, why no secret is created and how to get out of it
fn mismatch_message(undecryptable: &[String], ring: &Keyring) -> String {
    let problem = if ring.primary().is_some() {
        "`WARPGATE_ENCRYPTION_KEY` does not match the stored secrets: it cannot read one of Warpgate's own keys, or none of the encrypted secrets"
    } else {
        "`WARPGATE_ENCRYPTION_KEY` is not set, but there are encrypted stored secrets"
    };
    let list = if undecryptable.is_empty() {
        String::new()
    } else {
        format!(" Unreadable: {}.", undecryptable.join(", "))
    };
    format!(
        "{problem}. No new secret is created or encrypted, and SSH stays down while an SSH host key cannot be read.{list} To fix this, restart Warpgate with the key the secrets were stored with. If they were stored with several keys, set the current one and list the others in `WARPGATE_ENCRYPTION_KEY_OLD`. If the encryption key of an SSH client key is lost for good, delete or replace that client key."
    )
}

fn report_undecryptable(undecryptable: &[String], ring: &Keyring) {
    if undecryptable.is_empty() {
        return;
    }
    let list = undecryptable.join(", ");
    let count = undecryptable.len();
    emit_runtime_warning(match ring.primary() {
        Some(key) => format!(
            "{count} stored credential(s) were encrypted with a key other than the current `WARPGATE_ENCRYPTION_KEY` ({}) and cannot be used: {list}",
            key.fingerprint(),
        ),
        None => format!(
            "{count} stored credential(s) are encrypted, but `WARPGATE_ENCRYPTION_KEY` is not set, so those targets cannot be connected to: {list}"
        ),
    });
}

type RowId<E> = <<E as EntityTrait>::PrimaryKey as PrimaryKeyTrait>::ValueType;

async fn row_ids<E: EntityTrait>(
    db: &DatabaseConnection,
    id: E::Column,
) -> Result<Vec<RowId<E>>, DbErr>
where
    RowId<E>: TryGetableMany,
{
    E::find()
        .select_only()
        .column(id)
        .into_tuple()
        .all(db)
        .await
}

/// Reads a row under `FOR UPDATE`. The returned transaction holds the lock.
/// `None` means the row is gone. The lock makes the rewrite start from the
/// row's latest state: an earlier read would overwrite an admin edit or a
/// GitOps apply made during the pass.
async fn lock_row<E>(
    db: &DatabaseConnection,
    id: RowId<E>,
) -> Result<Option<(DatabaseTransaction, E::Model)>, DbErr>
where
    E: EntityTrait,
{
    let txn = begin_write(db).await?;
    let row = E::find_by_id(id).lock_exclusive().one(&txn).await?;
    Ok(row.map(|row| (txn, row)))
}

async fn rewrite_all(db: &DatabaseConnection) -> Result<usize, WarpgateError> {
    let mut rewritten = 0;

    for id in row_ids::<Target::Entity>(db, Target::Column::Id).await? {
        let Some((txn, target)) = lock_row::<Target::Entity>(db, id).await? else {
            continue;
        };
        let Some(mut options) = parsed_options(&target) else {
            continue;
        };
        if matches!(options.reencrypt_all(), Ok(true)) {
            let mut model: Target::ActiveModel = target.into();
            model.options = Set(serde_json::to_value(options)?);
            model.update(&txn).await?;
            txn.commit().await?;
            rewritten += 1;
        }
    }

    for id in row_ids::<SshClientKey::Entity>(db, SshClientKey::Column::Id).await? {
        let Some((txn, key)) = lock_row::<SshClientKey::Entity>(db, id).await? else {
            continue;
        };
        let mut secret_key = key.secret_key.clone();
        if matches!(secret_key.reencrypt_all(), Ok(true)) {
            let mut model: SshClientKey::ActiveModel = key.into();
            model.secret_key = Set(secret_key);
            model.update(&txn).await?;
            txn.commit().await?;
            rewritten += 1;
        }
    }

    for backend in SecretBackend::Entity::find().all(db).await? {
        let mut auth = backend.auth.clone();
        if matches!(auth.reencrypt_all(), Ok(true)) {
            let mut model: SecretBackend::ActiveModel = backend.into();
            model.auth = Set(auth);
            rewritten += update_unless_deleted(model.update(db).await)?;
        }
    }

    for kid in row_ids::<StatementKey::Entity>(db, StatementKey::Column::Kid).await? {
        let Some((txn, key)) = lock_row::<StatementKey::Entity>(db, kid).await? else {
            continue;
        };
        let mut secret_key = key.secret_key.clone();
        if matches!(secret_key.maybe_reencrypt(), Ok(true)) {
            let mut model: StatementKey::ActiveModel = key.into();
            model.secret_key = Set(secret_key);
            model.update(&txn).await?;
            txn.commit().await?;
            rewritten += 1;
        }
    }

    let parameters = Parameters::Entity::get(db).await?;
    let mut model = Parameters::ActiveModel {
        id: Set(parameters.id),
        ..Default::default()
    };
    let mut changed = false;
    for kind in SshHostKeyKind::ALL {
        let mut key = parameters.ssh_host_key(kind).clone();
        if matches!(key.reencrypt_all(), Ok(true)) {
            model.set(Parameters::Column::ssh_host_key(kind), key.into());
            changed = true;
        }
    }
    if let Some(mut source) = parameters.gitops_source.clone()
        && matches!(source.reencrypt_all(), Ok(true))
    {
        model.gitops_source = Set(Some(source));
        changed = true;
    }
    if let Some(mut secret) = parameters.gitops_webhook_secret.clone()
        && matches!(secret.reencrypt_all(), Ok(true))
    {
        model.gitops_webhook_secret = Set(Some(secret));
        changed = true;
    }
    if let Some(mut config) = parsed_recordings_storage(&parameters)
        && matches!(config.reencrypt_all(), Ok(true))
    {
        model.recordings_storage = Set(serde_json::to_string(&config)?);
        changed = true;
    }
    if changed {
        rewritten += update_unless_deleted(model.update(db).await)?;
    }

    Ok(rewritten)
}

fn update_unless_deleted<M>(result: Result<M, DbErr>) -> Result<usize, WarpgateError> {
    match result {
        Ok(_) => Ok(1),
        Err(DbErr::RecordNotUpdated) => Ok(0),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod statement_key_tests {
    use sea_orm::{Database, EntityTrait, Set};
    use time::OffsetDateTime;
    use warpgate_common::StoredSecret;
    use warpgate_db_entities::StatementKey::{self, StatementKeySlot};

    use super::*;

    async fn memory_db() -> DatabaseConnection {
        warpgate_db_entities::Parameters::set_config_migration_values(
            warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
        );
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        db
    }

    async fn add_key(db: &DatabaseConnection, kid: &str, slot: StatementKeySlot, secret: &str) {
        StatementKey::ActiveModel {
            kid: Set(kid.into()),
            public_key: Set("pub".into()),
            secret_key: Set(StoredSecret::from(secret.to_owned())),
            slot: Set(slot),
            created_at: Set(OffsetDateTime::now_utc()),
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// The statement keys are part of the credential check: a key stored
    /// under an envelope no configured key opens is reported by name (never
    /// by value), and a readable one is not; the rewrite pass reads every row.
    #[tokio::test]
    async fn the_statement_keys_are_probed_and_rewritten() {
        let db = memory_db().await;
        add_key(&db, "readable", StatementKeySlot::Active, "c2VlZA").await;
        assert!(probe_undecryptable(&db).await.unwrap().is_empty());

        let envelope = "wgenc:v1:abcdef12:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        add_key(&db, "locked", StatementKeySlot::Next, envelope).await;
        assert_eq!(
            probe_undecryptable(&db).await.unwrap(),
            ["session statement key `locked`"]
        );

        rewrite_all(&db).await.unwrap();
        let rows = StatementKey::Entity::find().all(&db).await.unwrap();
        assert_eq!(rows.len(), 2);
    }
}
