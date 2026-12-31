use russh::keys::{PublicKey, PublicKeyBase64};
use sea_orm::{ActiveModelTrait, ConnectionTrait, DatabaseConnection};
use uuid::Uuid;
use warpgate_common::{TargetId, UserId, WarpgateError};
use warpgate_core::limited_accounts::stores_accepted_host_key;
use warpgate_db_entities::{KnownHost, begin_write, lock_known_hosts};

pub struct KnownHosts {
    db: DatabaseConnection,
}

pub enum KnownHostValidationResult {
    Valid,
    Invalid {
        key_type: String,
        key_base64: String,
    },
    Unknown,
}

impl KnownHosts {
    pub fn new(db: &DatabaseConnection) -> Self {
        Self { db: db.clone() }
    }

    pub async fn validate(
        &self,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> Result<KnownHostValidationResult, sea_orm::DbErr> {
        let entries = KnownHost::Entity::at(&self.db, host, port).await?;

        let key_base64 = key.public_key_base64();
        if entries.iter().any(|x| x.key_base64 == key_base64) {
            return Ok(KnownHostValidationResult::Valid);
        }
        if let Some(first) = entries.first() {
            return Ok(KnownHostValidationResult::Invalid {
                key_type: first.key_type.clone(),
                key_base64: first.key_base64.clone(),
            });
        }
        Ok(KnownHostValidationResult::Unknown)
    }

    /// Stores a key that somebody accepted while connecting to the target
    /// `target_id`, or through it, unless [`stores_accepted_host_key`] says no
    /// at that moment. Returns whether it did.
    pub async fn trust_accepted(
        &self,
        limited_creator: Option<UserId>,
        target_id: TargetId,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> Result<bool, WarpgateError> {
        if limited_creator.is_none() {
            Self::trust(&self.db, host, port, key).await?;
            return Ok(true);
        }
        let txn = begin_write(&self.db).await?;
        lock_known_hosts(&txn).await?;
        if !stores_accepted_host_key(&txn, limited_creator, target_id, host, port).await? {
            return Ok(false);
        }
        Self::trust(&txn, host, port, key).await?;
        txn.commit().await?;
        Ok(true)
    }

    async fn trust<C: ConnectionTrait>(
        db: &C,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> Result<(), sea_orm::DbErr> {
        use sea_orm::ActiveValue::Set;

        let values = KnownHost::ActiveModel {
            id: Set(Uuid::new_v4()),
            host: Set(host.to_owned()),
            port: Set(port.into()),
            key_type: Set(key.algorithm().to_string()),
            key_base64: Set(key.public_key_base64()),
        };

        values.insert(db).await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use russh::keys::{Algorithm, PrivateKey};
    use sea_orm::{ConnectOptions, Database, EntityTrait, PaginatorTrait};
    use warpgate_common::helpers::rng::get_crypto_rng;
    use warpgate_core::resources::{Actor, targets};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    /// How many keys are stored when a limited account's target is accepted at
    /// `vm-1:22`, while a request that lets it leave the address is under way.
    async fn stored_while_leaving(moved_to: Option<&str>) -> u64 {
        // On disk in WAL mode, as in production: reads go on during a write.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        let mut options = ConnectOptions::new(format!("sqlite://{}?mode=rwc", path.display()));
        options.max_connections(5);
        let db = Database::connect(options).await.unwrap();
        let wal = db.execute_unprepared("PRAGMA journal_mode = WAL");
        wal.await.unwrap();
        set_config_migration_values(ConfigMigrationValues::default());
        migrate_database(&db).await.unwrap();
        let at = |host: &str| {
            let options = serde_json::json!({"ssh": {"host": host}});
            targets::TargetDataRequest {
                name: "vm".into(),
                description: None,
                options: serde_json::from_value(options).unwrap(),
                rate_limit_bytes_per_second: None,
                group_id: None,
                ticket_max_duration_seconds: None,
                ticket_requests_disabled: false,
                ticket_require_approval: false,
                require_approval: false,
                ticket_max_uses: None,
            }
        };
        let creator = UserId(Uuid::new_v4());
        let request = at("vm-1");
        let target = targets::create_for(&db, Actor::Admin, &request, Some(creator));
        let id = target.await.unwrap().skip_audit().id;
        let key = PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap();
        let known_hosts = KnownHosts::new(&db);

        let leaving = begin_write(&db).await.unwrap();
        if let Some(host) = moved_to {
            let request = at(host);
            let moved = targets::update_limited(&leaving, Actor::Admin, id, &request);
            moved.await.unwrap().skip_audit();
        } else {
            let _ = targets::delete(&leaving, Actor::Admin, id).await.unwrap();
        }
        let accepting = known_hosts.trust_accepted(Some(creator), id, "vm-1", 22, key.public_key());
        let (stored, ()) = tokio::join!(accepting, async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            leaving.commit().await.unwrap();
        });
        let count = KnownHost::Entity::find().count(&db).await.unwrap();
        assert_eq!(stored.unwrap(), count == 1);
        count
    }

    #[tokio::test]
    async fn an_accepted_key_is_not_stored_once_the_target_has_left_the_address() {
        assert_eq!(stored_while_leaving(None).await, 0, "deleted");
        assert_eq!(stored_while_leaving(Some("vm-2")).await, 0, "moved");
        assert_eq!(stored_while_leaving(Some("vm-1")).await, 1, "still there");
    }

    #[tokio::test]
    async fn a_key_is_known_for_its_own_spelling_of_the_host_only() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        set_config_migration_values(ConfigMigrationValues::default());
        migrate_database(&db).await.unwrap();
        // Finds text in any letter case, as MySQL does by default.
        for statement in [
            "DROP TABLE known_hosts",
            "CREATE TABLE known_hosts (id uuid_text PRIMARY KEY, \
             host varchar NOT NULL COLLATE NOCASE, port integer NOT NULL, \
             key_type varchar NOT NULL, key_base64 text NOT NULL)",
        ] {
            db.execute_unprepared(statement).await.unwrap();
        }
        let key = PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap();
        let known_hosts = KnownHosts::new(&db);
        KnownHosts::trust(&db, "vm-1", 22, key.public_key())
            .await
            .unwrap();

        for (host, port, valid) in [("vm-1", 22, true), ("VM-1", 22, false), ("vm-1", 23, false)] {
            let result = known_hosts.validate(host, port, key.public_key()).await;
            let known = match result.unwrap() {
                KnownHostValidationResult::Valid => true,
                KnownHostValidationResult::Unknown => false,
                KnownHostValidationResult::Invalid { .. } => panic!("another key for {host}"),
            };
            assert_eq!(known, valid, "{host}:{port}");
        }
    }
}
