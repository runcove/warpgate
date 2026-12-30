use russh::keys::{PublicKey, PublicKeyBase64};
use sea_orm::{ActiveModelTrait, DatabaseConnection};
use uuid::Uuid;
use warpgate_db_entities::KnownHost;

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

    pub async fn trust(
        &self,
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

        let db = &self.db;
        values.insert(db).await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::{Algorithm, PrivateKey};
    use sea_orm::{ConnectionTrait, Database};
    use warpgate_common::helpers::rng::get_crypto_rng;
    use warpgate_db_migrations::migrate_database;

    use super::*;

    #[tokio::test]
    async fn a_key_is_known_for_its_own_spelling_of_the_host_only() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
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
        known_hosts
            .trust("vm-1", 22, key.public_key())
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
