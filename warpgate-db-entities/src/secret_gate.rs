//! The one check before Warpgate creates or re-encrypts a secret on its own

use sea_orm::sea_query::{Alias, Query, SelectStatement};
use sea_orm::{ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr};
use warpgate_common::encryption::{env_keyring, is_envelope};

use crate::begin_write;

/// The text columns that hold the gateway's own keys in their stored form
const OWN_KEY_COLUMNS: &[(&str, &str)] = &[
    ("ssh_client_keys", "secret_key"),
    ("cove_statement_keys", "secret_key"),
    ("parameters", "ssh_host_key_ed25519"),
    ("parameters", "ssh_host_key_rsa"),
    ("parameters", "ssh_host_key_mldsa44_ed25519"),
];

/// Every other text column that holds a secret in its stored form
const TEXT_COLUMNS: &[(&str, &str)] = &[
    ("parameters", "gitops_webhook_secret"),
    ("parameters", "recordings_storage"),
];

/// Every JSON column with such secrets somewhere inside
const JSON_COLUMNS: &[(&str, &str)] = &[
    ("targets", "options"),
    ("secret_backends", "auth"),
    ("parameters", "gitops_source"),
];

/// Adds every encrypted string in `value` to `found`
fn collect_envelopes(value: serde_json::Value, found: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) if is_envelope(&s) => found.push(s),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_envelopes(item, found);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, item) in map {
                collect_envelopes(item, found);
            }
        }
        _ => {}
    }
}

/// Every encrypted value in these columns
async fn stored_envelopes<C: ConnectionTrait>(
    db: &C,
    columns: &[(&str, &str)],
    is_json: bool,
) -> Result<Vec<String>, DbErr> {
    let mut found = vec![];
    for &(table, column) in columns {
        let select = Query::select()
            .column(Alias::new(column))
            .from(Alias::new(table))
            .to_owned();
        for row in db.query_all(&select).await? {
            let value = if is_json {
                row.try_get::<Option<serde_json::Value>>("", column)?
            } else {
                // `recordings_storage` is JSON in a text column
                row.try_get::<Option<String>>("", column)?.map(|text| {
                    serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text))
                })
            };
            if let Some(value) = value {
                collect_envelopes(value, &mut found);
            }
        }
    }
    Ok(found)
}

/// Whether this process may store new secrets. It may not if any of these holds:
///
/// 1. there is an encrypted value anywhere in the database and no current key;
/// 2. one of the gateway's own keys (SSH client and host keys, statement keys)
///    is encrypted and does not open with the configured keys;
/// 3. there are encrypted values and none of them opens.
///
/// A stale value among the others, such as one target's password, is no reason.
/// A value that an old key opens counts as opened. A database without encrypted
/// values always allows it.
///
/// Reads columns by name rather than through the entities, so that a migration
/// can call it before later migrations have added theirs.
pub async fn may_store_new_secrets<C: ConnectionTrait>(db: &C) -> Result<bool, DbErr> {
    let own = stored_envelopes(db, OWN_KEY_COLUMNS, false).await?;
    let mut others = stored_envelopes(db, TEXT_COLUMNS, false).await?;
    others.extend(stored_envelopes(db, JSON_COLUMNS, true).await?);
    Ok(env_keyring().may_store_beside(&own, &others))
}

/// Locks the only row of the parameters until the transaction ends.
fn parameters_row_lock() -> SelectStatement {
    Query::select()
        .column(Alias::new("id"))
        .from(Alias::new("parameters"))
        .lock_exclusive()
        .to_owned()
}

/// Lets one change at a time decide by the targets which known SSH host keys
/// there are: a key that is stored because a target connects to its address,
/// and the keys that go when a target leaves an address. A lock on the target
/// is not enough, as each of two targets that leave one address looks for the
/// other. So all of them take the lock on the parameters row, the one row that
/// every database has.
///
/// Take it first in the transaction: what the transaction reads is then what
/// the holder before it has committed, on MySQL (REPEATABLE READ) too, and
/// nobody waits for this lock while holding another one. On SQLite
/// [`begin_write`] has taken the write lock already.
pub async fn lock_known_hosts<C: ConnectionTrait>(transaction: &C) -> Result<(), DbErr> {
    transaction.query_all(&parameters_row_lock()).await?;
    Ok(())
}

/// A transaction to store new secrets in, or `None` if
/// [`may_store_new_secrets`] says no. It holds the lock on the parameters row,
/// so of several nodes starting at once with different keys, the later ones see
/// what the first has stored.
pub async fn begin_secret_write(
    db: &DatabaseConnection,
) -> Result<Option<DatabaseTransaction>, DbErr> {
    let txn = begin_write(db).await?;
    txn.query_all(&parameters_row_lock()).await?;
    if may_store_new_secrets(&txn).await? {
        Ok(Some(txn))
    } else {
        txn.rollback().await?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::DbBackend;

    use super::*;

    #[test]
    fn the_parameters_row_is_locked_where_a_transaction_does_not_lock_the_database() {
        for (backend, locks) in [
            (DbBackend::Postgres, true),
            (DbBackend::MySql, true),
            (DbBackend::Sqlite, false),
        ] {
            let sql = backend.build(&parameters_row_lock()).to_string();
            assert_eq!(sql.ends_with("FOR UPDATE"), locks, "{sql}");
        }
    }
}
