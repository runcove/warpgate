//! Shared setup for the handler-level tests: an in-memory database, the
//! services over it, and request contexts for each kind of caller.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use poem::test::TestClient;
use poem::{Endpoint, EndpointExt};
use poem_openapi::OpenApiService;
use sea_orm::{
    ActiveModelTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection, EntityTrait,
    Set,
};
use tokio::sync::Mutex;
use uuid::Uuid;
use warpgate_common::{
    AdminPermissionSet, GlobalParams, PostQuantumPolicy, RoleId, SshClientKeyId, TargetId, UserId,
    WarpgateConfig, WarpgateConfigStore,
};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
};
use warpgate_core::cluster::Cluster;
use warpgate_core::login_protection::LoginProtectionService;
use warpgate_core::rate_limiting::RateLimiterRegistry;
use warpgate_core::recordings::SessionRecordings;
use warpgate_core::{
    ApprovalRequestSink, AuthStateStore, CachedParameter, DatabaseConfigProvider,
    SecretBackendRegistry, Services, State,
};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::{
    AdminRole, Role, SshClientKey, Target, User, UserAdminRoleAssignment, UserRoleAssignment,
};
use warpgate_db_migrations::migrate_database;

use super::AdminContext;

pub async fn setup_db() -> DatabaseConnection {
    set_config_migration_values(ConfigMigrationValues::default());
    let db = Database::connect("sqlite::memory:").await.unwrap();
    migrate_database(&db).await.unwrap();
    db
}

/// [`setup_db`] on disk in WAL mode, as in production, where a read goes on
/// while another connection writes. The folder is removed on drop.
pub async fn setup_file_db() -> (DatabaseConnection, tempfile::TempDir) {
    set_config_migration_values(ConfigMigrationValues::default());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite3");
    let mut options = ConnectOptions::new(format!("sqlite://{}?mode=rwc", path.display()));
    options.max_connections(5);
    let db = Database::connect(options).await.unwrap();
    db.execute_unprepared("PRAGMA journal_mode = WAL")
        .await
        .unwrap();
    migrate_database(&db).await.unwrap();
    (db, dir)
}

/// The services a node runs with, over `db`, with `prefixes` as
/// `http.access_role_name_prefixes`.
pub async fn services(db: &DatabaseConnection, prefixes: &[(&str, &str)]) -> Services {
    let params = GlobalParams::new(PathBuf::from("/warpgate.yaml"), false).unwrap();
    let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
    let cluster = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
    let post_quantum_policy = Arc::new(CachedParameter::new(db.clone(), |_| {
        Box::pin(async { Ok(PostQuantumPolicy::default()) })
    }));
    let mut store = WarpgateConfigStore::default();
    store.http.access_role_name_prefixes = prefixes
        .iter()
        .map(|(name, prefix)| ((*name).to_owned(), (*prefix).to_owned()))
        .collect::<BTreeMap<_, _>>();
    Services {
        db: db.clone(),
        recordings: Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id)),
        config: Arc::new(Mutex::new(WarpgateConfig { store })),
        state: State::new(
            db,
            &rate_limiter_registry,
            cluster.node_id,
            post_quantum_policy.clone(),
        ),
        cluster: cluster.clone(),
        rate_limiter_registry,
        config_provider: Arc::new(
            DatabaseConfigProvider::new(db, post_quantum_policy.clone()).into(),
        ),
        auth_state_store: Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
            db: db.clone(),
            cluster: cluster.clone(),
        }))),
        admin_token: Arc::new(None),
        login_protection: Arc::new(LoginProtectionService::new(db.clone()).await.unwrap()),
        global_params: Arc::new(params),
        listener_status: Default::default(),
        secret_backends: Arc::new(SecretBackendRegistry::new(db.clone())),
        post_quantum_policy,
        pending_closes: Default::default(),
        live_streams: Default::default(),
        viewer_slots: Default::default(),
        target_refusals: Default::default(),
    }
}

pub async fn context(
    services: &Services,
    auth: RequestAuthorization,
) -> AuthenticatedRequestContext {
    UnauthenticatedRequestContext::new(services.clone())
        .await
        .to_authenticated(auth)
}

/// A user's API token, as the request authorization of `username`.
pub fn user_token(username: &str) -> RequestAuthorization {
    RequestAuthorization::UserToken {
        user_id: UserId(Uuid::new_v4()),
        username: username.to_owned(),
    }
}

/// A user's API token for the user `user_id`.
pub fn user_token_for(username: &str, user_id: UserId) -> RequestAuthorization {
    RequestAuthorization::UserToken {
        user_id,
        username: username.to_owned(),
    }
}

/// An admin context holding every permission for `auth`.
pub async fn admin_as(services: &Services, auth: RequestAuthorization) -> AdminContext {
    AdminContext::for_test(context(services, auth).await, AdminPermissionSet::all())
}

/// An admin context holding exactly `permissions` for `auth`.
pub async fn admin_with(
    services: &Services,
    auth: RequestAuthorization,
    permissions: AdminPermissionSet,
) -> AdminContext {
    AdminContext::for_test(context(services, auth).await, permissions)
}

pub async fn insert_user(db: &DatabaseConnection, username: &str) -> User::Model {
    insert_user_by(db, username, None).await
}

/// A user created by the user `creator`.
pub async fn insert_user_by(
    db: &DatabaseConnection,
    username: &str,
    creator: Option<UserId>,
) -> User::Model {
    User::ActiveModel {
        id: Set(UserId(Uuid::new_v4())),
        username: Set(username.into()),
        description: Set(String::new()),
        credential_policy: Set(serde_json::json!({})),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        creator_user_id: Set(creator),
        allowed_ip_ranges: Set(serde_json::Value::Null),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap()
}

/// A user holding an access role named `role_name` (created here).
pub async fn insert_user_with_role(db: &DatabaseConnection, role_name: &str) -> User::Model {
    let user = insert_user(db, &format!("user-of-{role_name}")).await;
    let role = insert_role(db, role_name).await;
    UserRoleAssignment::Entity::idempotent_grant(db, user.id, role.id, None)
        .await
        .unwrap();
    user
}

pub async fn insert_role(db: &DatabaseConnection, name: &str) -> Role::Model {
    Role::ActiveModel {
        id: Set(RoleId(Uuid::new_v4())),
        name: Set(name.into()),
        description: Set(String::new()),
        is_default: Set(false),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap()
}

/// A stored SSH key, marked as default or not.
pub async fn insert_ssh_key(db: &DatabaseConnection, label: &str, is_default: bool) {
    SshClientKey::ActiveModel {
        id: Set(SshClientKeyId(Uuid::new_v4())),
        label: Set(label.into()),
        secret_key: Set("secret://vault/kv/ssh#key".parse().unwrap()),
        public_key: Set(label.into()),
        is_default: Set(is_default),
        provider: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
}

/// An SSH target at `host`:`port` (`None` leaves the port out, so it is 22)
/// created by `creator`.
pub async fn insert_ssh_target(
    db: &DatabaseConnection,
    name: &str,
    host: &str,
    port: Option<u16>,
    creator: Option<UserId>,
) -> Target::Model {
    let mut ssh = serde_json::json!({"host": host});
    if let Some(port) = port {
        ssh["port"] = port.into();
    }
    Target::ActiveModel {
        id: Set(TargetId(Uuid::new_v4())),
        name: Set(name.into()),
        description: Set(String::new()),
        kind: Set(Target::TargetKind::Ssh),
        options: Set(serde_json::json!({ "ssh": ssh })),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        ticket_max_uses: Set(None),
        require_approval: Set(false),
        creator_user_id: Set(creator),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap()
}

pub async fn insert_target(db: &DatabaseConnection, name: &str) -> Target::Model {
    Target::ActiveModel {
        id: Set(TargetId(Uuid::new_v4())),
        name: Set(name.into()),
        description: Set(String::new()),
        kind: Set(Target::TargetKind::Http),
        options: Set(serde_json::json!({"http": {"url": "http://h"}})),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        ticket_max_uses: Set(None),
        require_approval: Set(false),
        provider: Set(None),
        creator_user_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap()
}

/// A live user session with one target session on each of `target_ids`.
pub async fn insert_session_on(
    db: &DatabaseConnection,
    target_ids: &[TargetId],
) -> warpgate_common::UserSessionId {
    insert_session_of(db, UserId(Uuid::new_v4()), target_ids).await
}

/// [`insert_session_on`] for the user `user_id`.
pub async fn insert_session_of(
    db: &DatabaseConnection,
    user_id: UserId,
    target_ids: &[TargetId],
) -> warpgate_common::UserSessionId {
    insert_session_named(db, "alice", user_id, target_ids).await
}

/// [`insert_session_of`] with the session's username `username`. It is a
/// browser session: no node owns it.
pub async fn insert_session_named(
    db: &DatabaseConnection,
    username: &str,
    user_id: UserId,
    target_ids: &[TargetId],
) -> warpgate_common::UserSessionId {
    let id = warpgate_common::UserSessionId(Uuid::new_v4());
    let started = time::OffsetDateTime::now_utc();
    warpgate_db_entities::UserSession::ActiveModel {
        id: Set(id),
        username: Set(Some(username.into())),
        user_id: Set(Some(user_id)),
        remote_address: Set("127.0.0.1:22".into()),
        started: Set(started),
        ended: Set(None),
        protocol: Set("HTTP".into()),
        node_id: Set(None),
        auth_state_node_id: Set(None),
        opened_from: Set(None),
        closed: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    for target_id in target_ids {
        warpgate_db_entities::TargetSession::ActiveModel {
            id: Set(warpgate_common::TargetSessionId(Uuid::new_v4())),
            user_session_id: Set(id),
            target_snapshot: Set(r#"{"name":"t"}"#.into()),
            target_id: Set(*target_id),
            started: Set(started),
            ended: Set(None),
            ticket_id: Set(None),
            node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
    }
    id
}

/// Gives `user` the built-in admin role.
pub async fn make_admin(services: &Services, user: UserId) {
    let role = AdminRole::Entity::find().one(&services.db).await.unwrap();
    UserAdminRoleAssignment::ActiveModel {
        user_id: Set(user),
        admin_role_id: Set(role.unwrap().id),
    }
    .insert(&services.db)
    .await
    .unwrap();
}

/// The admin API for the caller `auth`.
pub async fn api(services: &Services, auth: RequestAuthorization) -> TestClient<impl Endpoint> {
    let service = OpenApiService::new(crate::api::get(), "test", "1");
    TestClient::new(service.data(context(services, auth).await))
}

/// A web session of `user`.
pub fn signed_in(user: &User::Model) -> RequestAuthorization {
    RequestAuthorization::Session(SessionAuthorization::User {
        user_id: user.id,
        username: user.username.clone(),
    })
}

pub async fn grant(services: &Services, user: &User::Model, role: &Role::Model) {
    UserRoleAssignment::Entity::idempotent_grant(&services.db, user.id, role.id, None)
        .await
        .unwrap();
}
