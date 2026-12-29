use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::types::ToJSON;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, ModelTrait, QueryFilter,
    QueryOrder, Set,
};
use uuid::Uuid;
use warpgate_common::{
    AdminPermission, PostQuantumService, Secret, UserId, UserRequireCredentialsPolicy,
    WarpgateError,
};
use warpgate_common_http::errors::bad_request;
use warpgate_core::login_protection::LoginProtectionService;
use warpgate_core::resources::audit::{self, Audited, ComparableValues, RowKind, Subject};
use warpgate_db_entities::{LdapServer, Parameters, User};
use warpgate_ldap::{LdapTls, LdapUser, LdapUsernameAttribute};
use warpgate_tls::{TlsCryptoLevel, TlsMode};

use super::AdminContext;
use crate::api::common::case_insensitive_search;

pub async fn ldap_crypto_level(admin: &AdminContext) -> Result<TlsCryptoLevel, WarpgateError> {
    admin
        .services()
        .service_crypto_level(PostQuantumService::Ldap)
        .await
}

/// The connection test and base DN discovery read only these fields. The
/// user lookup fields keep their defaults
async fn connection_config(
    admin: &AdminContext,
    host: &str,
    port: i32,
    bind_dn: &str,
    bind_password: String,
    tls_mode: TlsMode,
    tls_verify: bool,
) -> Result<warpgate_ldap::LdapConfig, WarpgateError> {
    Ok(warpgate_ldap::LdapConfig {
        host: host.into(),
        port: port as u16,
        bind_dn: bind_dn.into(),
        bind_password,
        tls: LdapTls::new(tls_mode, ldap_crypto_level(admin).await?),
        tls_verify,
        base_dns: vec![],
        user_filter: String::new(),
        username_attribute: LdapUsernameAttribute::Cn,
        ssh_key_attribute: String::new(),
        uuid_attribute: None,
    })
}

#[derive(Object)]
struct ImportLdapUsersRequest {
    dns: Vec<String>,
}

#[derive(ApiResponse)]
enum ImportLdapUsersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<String>>), // List of imported usernames
    #[oai(status = 404)]
    NotFound,
}

pub struct ImportApi;

#[OpenApi]
impl ImportApi {
    #[oai(
        path = "/ldap-servers/:id/import-users",
        method = "post",
        operation_id = "import_ldap_users"
    )]
    async fn api_import_ldap_users(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
        body: Json<ImportLdapUsersRequest>,
    ) -> Result<ImportLdapUsersResponse, WarpgateError> {
        admin.require(AdminPermission::UsersCreate)?;

        if !std::env::var("WARPGATE_UNDER_TEST")
            .unwrap_or_default()
            .is_empty()
        {
            return Ok(ImportLdapUsersResponse::Ok(Json(vec![])));
        }

        let db = &admin.services().db;
        let parameters = Parameters::Entity::get(db).await?;
        let Some(server) = LdapServer::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(ImportLdapUsersResponse::NotFound);
        };
        let ldap_config = server.ldap_config(ldap_crypto_level(&admin).await?)?;
        let all_users = warpgate_ldap::list_users(&ldap_config).await?;
        let role_prefix = super::common::caller_prefix(&admin).await;
        let mut imported = Vec::new();
        for dn in &body.dns {
            if let Some(user) = all_users.iter().find(|u| &u.dn == dn) {
                let policy = parameters.default_credential_policy()?;
                if import_ldap_user(&admin, &server, user, policy, role_prefix.as_deref()).await? {
                    imported.push(user.username.clone());
                }
            }
        }
        Ok(ImportLdapUsersResponse::Ok(Json(imported)))
    }
}

/// Creates the account of one directory user. `false`, with nothing created,
/// if its username is taken.
async fn import_ldap_user(
    admin: &AdminContext,
    server: &LdapServer::Model,
    user: &LdapUser,
    credential_policy: UserRequireCredentialsPolicy,
    role_prefix: Option<&str>,
) -> Result<bool, WarpgateError> {
    let db = &admin.services().db;
    if User::Entity::username_taken(db, &user.username, None).await? {
        return Ok(false);
    }
    let values = User::ActiveModel {
        id: Set(UserId(Uuid::new_v4())),
        username: Set(user.username.clone()),
        credential_policy: Set(serde_json::to_value(credential_policy)?),
        description: Set(user.display_name.clone().unwrap_or_default()),
        rate_limit_bytes_per_second: Set(None),
        ldap_object_uuid: Set(Some(user.object_uuid)),
        creator_user_id: Set(admin.auth.as_full_user().map(|user| user.user_id())),
        ldap_server_id: Set(Some(server.id)),
        allowed_ip_ranges: Set(serde_json::Value::Null),
        ..Default::default()
    };
    let created = LoginProtectionService::insert_new_user(db, values).await?;
    super::users::on_user_created(
        db,
        &created,
        admin.auth.user_id(),
        admin.auth.username().map(String::as_str),
        role_prefix,
    )
    .await?;
    Ok(true)
}

/// The audit log compares the fields of `LdapServerResponse`, plus
/// `bind_password` as a credential. A column that the API doesn't return is
/// not logged
struct Audit<'a>(&'a LdapServer::Model);

impl Audited for Audit<'_> {
    fn subject(&self) -> Subject {
        Subject::Row(RowKind::LdapServer, self.0.id)
    }

    fn name(&self) -> String {
        self.0.name.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        _db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let view = LdapServerResponse::from(self.0.clone()).to_json();
        let with_password = |password: &str| {
            let mut columns = view.clone();
            if let Some(serde_json::Value::Object(columns)) = &mut columns {
                columns.insert("bind_password".into(), password.into());
            }
            columns
        };
        audit::columns(&with_password(&self.0.bind_password), &with_password(""))
    }
}

#[derive(Object)]
struct LdapServerResponse {
    id: Uuid,
    name: String,
    host: String,
    port: i32,
    bind_dn: String,
    user_filter: String,
    base_dns: Vec<String>,
    tls_mode: TlsMode,
    tls_verify: bool,
    enabled: bool,
    auto_link_sso_users: bool,
    description: String,
    username_attribute: LdapUsernameAttribute,
    ssh_key_attribute: String,
    uuid_attribute: String,
}

impl From<LdapServer::Model> for LdapServerResponse {
    fn from(model: LdapServer::Model) -> Self {
        let base_dns: Vec<String> = serde_json::from_value(model.base_dns).unwrap_or_default();
        Self {
            id: model.id,
            name: model.name,
            host: model.host,
            port: model.port,
            bind_dn: model.bind_dn,
            user_filter: model.user_filter,
            base_dns,
            tls_mode: TlsMode::from(model.tls_mode.as_str()),
            tls_verify: model.tls_verify,
            enabled: model.enabled,
            auto_link_sso_users: model.auto_link_sso_users,
            description: model.description,
            username_attribute: model
                .username_attribute
                .as_str()
                .parse()
                .unwrap_or(LdapUsernameAttribute::Cn),
            ssh_key_attribute: model.ssh_key_attribute,
            uuid_attribute: model.uuid_attribute,
        }
    }
}

#[derive(Object)]
struct CreateLdapServerRequest {
    name: String,
    host: String,
    #[oai(
        default = "default_port",
        validator(minimum(value = "1"), maximum(value = "65535"))
    )]
    port: i32,
    bind_dn: String,
    bind_password: Secret<String>,
    #[oai(default = "default_user_filter")]
    user_filter: String,
    #[oai(default = "default_tls_mode")]
    tls_mode: TlsMode,
    #[oai(default = "default_tls_verify")]
    tls_verify: bool,
    #[oai(default = "default_enabled")]
    enabled: bool,
    #[oai(default = "default_auto_link_sso_users")]
    auto_link_sso_users: bool,
    description: Option<String>,
    #[oai(default = "default_username_attribute")]
    username_attribute: LdapUsernameAttribute,
    #[oai(default = "default_ssh_key_attribute")]
    ssh_key_attribute: String,
    #[oai(default = "default_uuid_attribute")]
    uuid_attribute: String,
}

const fn default_port() -> i32 {
    389
}

fn default_user_filter() -> String {
    "(objectClass=person)".to_string()
}

const fn default_tls_mode() -> TlsMode {
    TlsMode::Preferred
}

const fn default_tls_verify() -> bool {
    true
}

const fn default_enabled() -> bool {
    true
}

const fn default_auto_link_sso_users() -> bool {
    false
}

const fn default_username_attribute() -> LdapUsernameAttribute {
    LdapUsernameAttribute::Cn
}

fn default_ssh_key_attribute() -> String {
    "sshPublicKey".to_string()
}

const fn default_uuid_attribute() -> String {
    String::new()
}

#[derive(Object)]
struct UpdateLdapServerRequest {
    name: String,
    host: String,
    #[oai(validator(minimum(value = "1"), maximum(value = "65535")))]
    port: i32,
    bind_dn: String,
    bind_password: Option<Secret<String>>,
    user_filter: String,
    tls_mode: TlsMode,
    tls_verify: bool,
    enabled: bool,
    auto_link_sso_users: bool,
    description: Option<String>,
    username_attribute: LdapUsernameAttribute,
    ssh_key_attribute: String,
    uuid_attribute: String,
}

#[derive(Object)]
struct TestLdapServerRequest {
    host: String,
    #[oai(validator(minimum(value = "1"), maximum(value = "65535")))]
    port: i32,
    bind_dn: String,
    bind_password: Secret<String>,
    tls_mode: TlsMode,
    tls_verify: bool,
}

#[derive(Object)]
struct TestLdapServerResponse {
    success: bool,
    message: String,
    base_dns: Option<Vec<String>>,
}

#[derive(Object)]
struct LdapUserResponse {
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    dn: String,
}

impl From<warpgate_ldap::LdapUser> for LdapUserResponse {
    fn from(user: warpgate_ldap::LdapUser) -> Self {
        Self {
            username: user.username,
            email: user.email,
            display_name: user.display_name,
            dn: user.dn,
        }
    }
}

#[derive(ApiResponse)]
enum GetLdapServersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<LdapServerResponse>>),
}

#[derive(ApiResponse)]
enum CreateLdapServerResponse {
    #[oai(status = 201)]
    Created(Json<LdapServerResponse>),

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

#[derive(ApiResponse)]
#[allow(dead_code)]
enum TestLdapServerConnectionResponse {
    #[oai(status = 200)]
    Ok(Json<TestLdapServerResponse>),

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(
        path = "/ldap-servers",
        method = "get",
        operation_id = "get_ldap_servers"
    )]
    async fn api_get_all_ldap_servers(
        &self,
        admin: AdminContext,
        search: Query<Option<String>>,
    ) -> Result<GetLdapServersResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let db = &admin.services().db;

        let mut query = LdapServer::Entity::find().order_by_asc(LdapServer::Column::Name);

        if let Some(ref search) = *search {
            query = query.filter(case_insensitive_search(search, [LdapServer::Column::Name]));
        }

        let servers = query.all(db).await.map_err(WarpgateError::from)?;

        Ok(GetLdapServersResponse::Ok(Json(
            servers.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/ldap-servers",
        method = "post",
        operation_id = "create_ldap_server"
    )]
    async fn api_create_ldap_server(
        &self,
        admin: AdminContext,
        body: Json<CreateLdapServerRequest>,
    ) -> Result<CreateLdapServerResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        if body.name.is_empty() {
            return Ok(CreateLdapServerResponse::BadRequest(bad_request(
                "Name cannot be empty",
            )));
        }

        let db = &admin.services().db;

        // Check if name already exists
        let existing = LdapServer::Entity::find()
            .filter(LdapServer::Column::Name.eq(&body.name))
            .one(db)
            .await?;

        if existing.is_some() {
            return Err(WarpgateError::NameTaken);
        }

        let ldap_config = connection_config(
            &admin,
            &body.host,
            body.port,
            &body.bind_dn,
            body.bind_password.expose_secret().clone(),
            body.tls_mode,
            body.tls_verify,
        )
        .await?;

        // Discover base DNs
        let base_dns = if std::env::var("WARPGATE_UNDER_TEST")
            .unwrap_or_default()
            .is_empty()
        {
            warpgate_ldap::discover_base_dns(&ldap_config).await?
        } else {
            vec![]
        };

        let base_dns_json = serde_json::to_value(&base_dns)?;

        let values = LdapServer::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(body.name.clone()),
            host: Set(body.host.clone()),
            port: Set(body.port),
            bind_dn: Set(body.bind_dn.clone()),
            bind_password: Set(body.bind_password.expose_secret().clone()),
            user_filter: Set(body.user_filter.clone()),
            base_dns: Set(base_dns_json),
            tls_mode: Set(String::from(body.tls_mode)),
            tls_verify: Set(body.tls_verify),
            enabled: Set(body.enabled),
            auto_link_sso_users: Set(body.auto_link_sso_users),
            description: Set(body.description.clone().unwrap_or_default()),
            username_attribute: Set(body.username_attribute.attribute_name().into()),
            ssh_key_attribute: Set(body.ssh_key_attribute.clone()),
            uuid_attribute: Set(body.uuid_attribute.clone()),
        };

        let server = values.insert(db).await.map_err(WarpgateError::from)?;
        audit::created(db, admin.changed_by(), &Audit(&server)).await;

        Ok(CreateLdapServerResponse::Created(Json(server.into())))
    }

    #[oai(
        path = "/ldap-servers/test",
        method = "post",
        operation_id = "test_ldap_server_connection"
    )]
    async fn api_test_ldap_server(
        &self,
        admin: AdminContext,
        body: Json<TestLdapServerRequest>,
    ) -> Result<TestLdapServerConnectionResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let ldap_config = connection_config(
            &admin,
            &body.host,
            body.port,
            &body.bind_dn,
            body.bind_password.expose_secret().clone(),
            body.tls_mode,
            body.tls_verify,
        )
        .await?;

        if std::env::var("WARPGATE_UNDER_TEST")
            .unwrap_or_default()
            .is_empty()
        {
            match warpgate_ldap::test_connection(&ldap_config).await {
                Ok(_) => {
                    tracing::info!(host = ?body.host, port = body.port, "LDAP connection test succeeded");
                    // Try to discover base DNs
                    let base_dns = warpgate_ldap::discover_base_dns(&ldap_config).await.ok();

                    Ok(TestLdapServerConnectionResponse::Ok(Json(
                        TestLdapServerResponse {
                            success: true,
                            message: "Connection successful".to_string(),
                            base_dns,
                        },
                    )))
                }
                Err(e) => {
                    tracing::warn!(host = ?body.host, port = body.port, "LDAP connection test failed");
                    Ok(TestLdapServerConnectionResponse::Ok(Json(
                        TestLdapServerResponse {
                            success: false,
                            message: format!("Connection failed: {e:#}"),
                            base_dns: None,
                        },
                    )))
                }
            }
        } else {
            Ok(TestLdapServerConnectionResponse::Ok(Json(
                TestLdapServerResponse {
                    success: true,
                    message: "Connection successful".to_string(),
                    base_dns: Some(vec![]),
                },
            )))
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum GetLdapServerResponse {
    #[oai(status = 200)]
    Ok(Json<LdapServerResponse>),

    #[oai(status = 404)]
    NotFound,
}

/// Saving runs base DN discovery, which binds to the server with the stored
/// password
fn bind_destination_changed(server: &LdapServer::Model, body: &UpdateLdapServerRequest) -> bool {
    // Every field is listed so that a new one does not compile until it is
    // either compared or ignored here
    let LdapServer::Model {
        host,
        port,
        bind_dn,
        tls_mode,
        tls_verify,
        id: _,
        name: _,
        bind_password: _,
        user_filter: _,
        base_dns: _,
        enabled: _,
        auto_link_sso_users: _,
        description: _,
        username_attribute: _,
        ssh_key_attribute: _,
        uuid_attribute: _,
    } = server;
    *host != body.host
        || *port != body.port
        || *bind_dn != body.bind_dn
        || body.tls_mode < TlsMode::from(tls_mode.as_str())
        || (*tls_verify && !body.tls_verify)
}

#[derive(ApiResponse)]
enum UpdateLdapServerResponse {
    #[oai(status = 200)]
    Ok(Json<LdapServerResponse>),

    #[oai(status = 404)]
    NotFound,

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

#[derive(ApiResponse)]
enum DeleteLdapServerResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(
        path = "/ldap-servers/:id",
        method = "get",
        operation_id = "get_ldap_server"
    )]
    async fn api_get_ldap_server(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<GetLdapServerResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let db = &admin.services().db;

        let Some(server) = LdapServer::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetLdapServerResponse::NotFound);
        };

        Ok(GetLdapServerResponse::Ok(Json(server.into())))
    }

    #[oai(
        path = "/ldap-servers/:id",
        method = "put",
        operation_id = "update_ldap_server"
    )]
    async fn api_update_ldap_server(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
        body: Json<UpdateLdapServerRequest>,
    ) -> Result<UpdateLdapServerResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let db = &admin.services().db;

        let Some(server) = LdapServer::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UpdateLdapServerResponse::NotFound);
        };

        if body.bind_password.is_none() && bind_destination_changed(&server, &body) {
            return Ok(UpdateLdapServerResponse::BadRequest(bad_request(
                "The bind password is required when changing the host, port or bind DN, or weakening TLS",
            )));
        }

        let mut model: LdapServer::ActiveModel = server.clone().into();

        // Update fields
        model.name = Set(body.name.clone());
        model.host = Set(body.host.clone());
        model.port = Set(body.port);
        model.bind_dn = Set(body.bind_dn.clone());
        if let Some(password) = &body.bind_password {
            model.bind_password = Set(password.expose_secret().clone());
        }
        model.user_filter = Set(body.user_filter.clone());
        model.tls_mode = Set(String::from(body.tls_mode));
        model.tls_verify = Set(body.tls_verify);
        model.enabled = Set(body.enabled);
        model.auto_link_sso_users = Set(body.auto_link_sso_users);
        model.description = Set(body.description.clone().unwrap_or_default());
        model.username_attribute = Set(body.username_attribute.attribute_name().into());
        model.ssh_key_attribute = Set(body.ssh_key_attribute.clone());
        model.uuid_attribute = Set(body.uuid_attribute.clone());

        let ldap_config = connection_config(
            &admin,
            &body.host,
            body.port,
            &body.bind_dn,
            body.bind_password.as_ref().map_or_else(
                || server.bind_password.clone(),
                |p| p.expose_secret().clone(),
            ),
            body.tls_mode,
            body.tls_verify,
        )
        .await?;

        if let Ok(base_dns) = warpgate_ldap::discover_base_dns(&ldap_config).await {
            model.base_dns = Set(serde_json::to_value(&base_dns)?);
        }

        let updated = model.update(db).await?;
        audit::updated(db, admin.changed_by(), &Audit(&server), &Audit(&updated)).await;

        Ok(UpdateLdapServerResponse::Ok(Json(updated.into())))
    }

    #[oai(
        path = "/ldap-servers/:id",
        method = "delete",
        operation_id = "delete_ldap_server"
    )]
    async fn api_delete_ldap_server(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<DeleteLdapServerResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let db = &admin.services().db;

        let Some(server) = LdapServer::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteLdapServerResponse::NotFound);
        };

        server
            .clone()
            .delete(db)
            .await
            .map_err(WarpgateError::from)?;
        audit::deleted(admin.changed_by(), &Audit(&server));

        Ok(DeleteLdapServerResponse::Deleted)
    }
}

#[derive(ApiResponse)]
enum GetLdapUsersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<LdapUserResponse>>),

    #[oai(status = 404)]
    NotFound,

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

pub struct QueryApi;

#[OpenApi]
impl QueryApi {
    #[oai(
        path = "/ldap-servers/:id/users",
        method = "get",
        operation_id = "get_ldap_users"
    )]
    async fn api_get_ldap_users(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<GetLdapUsersResponse, WarpgateError> {
        admin.require(AdminPermission::UsersCreate)?;

        let db = &admin.services().db;

        let Some(server) = LdapServer::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetLdapUsersResponse::NotFound);
        };

        if !std::env::var("WARPGATE_UNDER_TEST")
            .unwrap_or_default()
            .is_empty()
        {
            return Ok(GetLdapUsersResponse::Ok(Json(vec![])));
        }

        let ldap_config = server.ldap_config(ldap_crypto_level(&admin).await?)?;
        let users = match warpgate_ldap::list_users(&ldap_config).await {
            Ok(users) => users,
            Err(e) => {
                return Ok(GetLdapUsersResponse::BadRequest(bad_request(format!(
                    "Failed to query users: {e}"
                ))));
            }
        };
        let mut users = users.into_iter().map(Into::into).collect::<Vec<_>>();
        users.sort_by_key(|u: &LdapUserResponse| u.username.clone());
        Ok(GetLdapUsersResponse::Ok(Json(users)))
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::IntoActiveModel;
    use serde_json::json;

    use super::*;

    fn stored(tls_mode: &str, tls_verify: bool) -> LdapServer::Model {
        LdapServer::Model {
            id: Uuid::nil(),
            name: "ldap".into(),
            host: "ldap.example.com".into(),
            port: 636,
            bind_dn: "cn=admin,dc=example,dc=com".into(),
            bind_password: "stored-password".into(),
            user_filter: "(objectClass=person)".into(),
            base_dns: json!(["dc=example,dc=com"]),
            tls_mode: tls_mode.into(),
            tls_verify,
            enabled: true,
            auto_link_sso_users: false,
            description: String::new(),
            username_attribute: "cn".into(),
            ssh_key_attribute: "sshPublicKey".into(),
            uuid_attribute: String::new(),
        }
    }

    fn unchanged_request(server: &LdapServer::Model) -> UpdateLdapServerRequest {
        UpdateLdapServerRequest {
            name: server.name.clone(),
            host: server.host.clone(),
            port: server.port,
            bind_dn: server.bind_dn.clone(),
            bind_password: None,
            user_filter: server.user_filter.clone(),
            tls_mode: TlsMode::from(server.tls_mode.as_str()),
            tls_verify: server.tls_verify,
            enabled: server.enabled,
            auto_link_sso_users: server.auto_link_sso_users,
            description: None,
            username_attribute: LdapUsernameAttribute::Cn,
            ssh_key_attribute: server.ssh_key_attribute.clone(),
            uuid_attribute: server.uuid_attribute.clone(),
        }
    }

    #[test]
    fn bind_destination_unchanged() {
        let server = stored("Required", true);
        let mut body = unchanged_request(&server);
        assert!(!bind_destination_changed(&server, &body));

        // Fields that do not decide where the password goes
        body.name = "renamed".into();
        body.user_filter = "(uid=*)".into();
        body.enabled = false;
        body.auto_link_sso_users = true;
        body.description = Some("changed".into());
        body.ssh_key_attribute = "other".into();
        body.uuid_attribute = "entryUUID".into();
        assert!(!bind_destination_changed(&server, &body));
    }

    #[test]
    fn bind_destination_host_change() {
        let server = stored("Required", true);
        let mut body = unchanged_request(&server);
        body.host = "attacker.example.net".into();
        assert!(bind_destination_changed(&server, &body));
    }

    #[test]
    fn bind_destination_port_change() {
        let server = stored("Required", true);
        let mut body = unchanged_request(&server);
        body.port = 389;
        assert!(bind_destination_changed(&server, &body));
    }

    #[test]
    fn bind_destination_bind_dn_change() {
        let server = stored("Required", true);
        let mut body = unchanged_request(&server);
        body.bind_dn = "cn=other,dc=example,dc=com".into();
        assert!(bind_destination_changed(&server, &body));
    }

    #[test]
    fn bind_destination_tls_downgrade() {
        let server = stored("Required", true);
        for weaker in [TlsMode::Preferred, TlsMode::Disabled] {
            let mut body = unchanged_request(&server);
            body.tls_mode = weaker;
            assert!(bind_destination_changed(&server, &body), "{weaker:?}");
        }

        let server = stored("Preferred", true);
        let mut body = unchanged_request(&server);
        body.tls_mode = TlsMode::Disabled;
        assert!(bind_destination_changed(&server, &body));
    }

    #[test]
    fn bind_destination_tls_upgrade_is_not_a_change() {
        let server = stored("Disabled", true);
        for stronger in [TlsMode::Preferred, TlsMode::Required] {
            let mut body = unchanged_request(&server);
            body.tls_mode = stronger;
            assert!(!bind_destination_changed(&server, &body), "{stronger:?}");
        }
    }

    #[test]
    fn bind_destination_tls_verify_disabled() {
        let server = stored("Required", true);
        let mut body = unchanged_request(&server);
        body.tls_verify = false;
        assert!(bind_destination_changed(&server, &body));

        // Turning verification on never sends the password anywhere new
        let server = stored("Required", false);
        let mut body = unchanged_request(&server);
        body.tls_verify = true;
        assert!(!bind_destination_changed(&server, &body));
    }

    #[tokio::test]
    async fn import_skips_a_name_taken_in_another_case() {
        use sea_orm::PaginatorTrait;
        use warpgate_common_http::RequestAuthorization;
        use warpgate_db_entities::FailedLoginAttempt;

        use crate::api::test_support::{admin_as, insert_user, services, setup_db};

        for (existing, imported) in [
            ("alice", "Alice"),
            ("Alice", "alice"),
            ("émile", "Émile"),
            ("Émile", "émile"),
        ] {
            let db = setup_db().await;
            let services = services(&db, &[]).await;
            let server = stored("Required", true)
                .into_active_model()
                .insert(&db)
                .await
                .unwrap();
            insert_user(&db, existing).await;
            let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
            let import = async |username: &str| {
                let user = LdapUser {
                    username: username.into(),
                    email: None,
                    display_name: None,
                    dn: format!("cn={username},dc=example,dc=com"),
                    object_uuid: Uuid::new_v4(),
                    ssh_public_keys: vec![],
                };
                import_ldap_user(&admin, &server, &user, Default::default(), None)
                    .await
                    .unwrap()
            };

            assert!(
                !import(imported).await,
                "imported {imported:?} next to {existing:?}"
            );
            assert_eq!(User::Entity::find().count(&db).await.unwrap(), 1);
            // What was counted under a name before does not meet its new user.
            FailedLoginAttempt::ActiveModel {
                id: Set(Uuid::new_v4()),
                username: Set("carol".into()),
                remote_ip: Set("192.0.2.1".into()),
                protocol: Set("HTTP".into()),
                credential_type: Set("password".into()),
                timestamp: Set(time::OffsetDateTime::now_utc()),
            }
            .insert(&db)
            .await
            .unwrap();
            assert!(import("carol").await);
            assert_eq!(User::Entity::find().count(&db).await.unwrap(), 2);
            let attempts = FailedLoginAttempt::Entity::find();
            assert_eq!(attempts.count(&db).await.unwrap(), 0);
        }
    }
}
