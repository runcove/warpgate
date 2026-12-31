//! What an account limited by `http.access_role_name_prefixes` finds in the
//! lists and reads of the admin API, asked through the routes themselves, next
//! to what an administrator who is not limited and the admin token find.

use poem::Endpoint;
use poem::http::{Method, StatusCode};
use poem::test::TestClient;
use sea_orm::{ActiveModelTrait, EntityTrait, IntoActiveModel, Set};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;
use warpgate_common_http::RequestAuthorization;
use warpgate_core::Services;
use warpgate_db_entities::{
    AdminRole, KnownHost, Role, SshClientKey, Target, TargetRoleAssignment, User,
    UserRoleAssignment,
};

use super::test_support::{
    api, grant, insert_role, insert_ssh_key, insert_ssh_target, insert_target, insert_user,
    insert_user_by, make_admin, services, setup_db, signed_in,
};

struct Gateway {
    services: Services,
    acc: User::Model,
    root: User::Model,
    /// Created by the limited account, without a role.
    made: User::Model,
    /// Holds a role inside the prefix and one outside.
    shared: User::Model,
    /// Holds a role that opens a target of the limited account.
    reaches: User::Model,
    /// Had a role inside the prefix, and holds one outside.
    gone: User::Model,
    stranger: User::Model,
    inside: Role::Model,
    opens: Role::Model,
    outside: Role::Model,
    own_target: Target::Model,
}

impl Gateway {
    async fn new() -> Self {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        // The migrations bring roles of their own.
        Role::Entity::delete_many().exec(&db).await.unwrap();
        User::Entity::delete_many().exec(&db).await.unwrap();
        let svc = insert_user(&db, "svc").await;
        let root = insert_user(&db, "root").await;
        make_admin(&services, svc.id).await;
        make_admin(&services, root.id).await;
        let inside = insert_role(&db, "team-a/ops").await;
        let opens = insert_role(&db, "everyone").await;
        let outside = insert_role(&db, "team-b/ops").await;
        let own_target = insert_ssh_target(&db, "own", "10.0.0.1", None, Some(svc.id)).await;
        TargetRoleAssignment::ActiveModel {
            target_id: Set(own_target.id),
            role_id: Set(opens.id),
        }
        .insert(&db)
        .await
        .unwrap();

        let made = insert_user_by(&db, "made", Some(svc.id)).await;
        let shared = insert_user(&db, "shared").await;
        grant(&services, &shared, &inside).await;
        grant(&services, &shared, &outside).await;
        let reaches = insert_user(&db, "reaches").await;
        grant(&services, &reaches, &opens).await;
        let gone = insert_user(&db, "gone").await;
        grant(&services, &gone, &outside).await;
        let mut revoked =
            UserRoleAssignment::Entity::idempotent_grant(&db, gone.id, inside.id, None)
                .await
                .unwrap()
                .into_active_model();
        revoked.revoked_at = Set(Some(OffsetDateTime::now_utc()));
        revoked.update(&db).await.unwrap();
        let mut stranger = insert_user(&db, "Élise Stranger").await.into_active_model();
        stranger.description = Set("works at night".into());
        stranger.rate_limit_bytes_per_second = Set(Some(1000));
        stranger.credential_policy = Set(json!({"ssh": ["publickey"]}));
        stranger.allowed_ip_ranges = Set(json!(["10.0.0.0/8"]));
        let stranger = stranger.update(&db).await.unwrap();
        grant(&services, &stranger, &outside).await;
        Self {
            services,
            acc: svc,
            root,
            made,
            shared,
            reaches,
            gone,
            stranger,
            inside,
            opens,
            outside,
            own_target,
        }
    }

    async fn limited(&self) -> TestClient<impl Endpoint> {
        api(&self.services, signed_in(&self.acc)).await
    }

    /// The callers that are not limited, by name.
    async fn unlimited(&self) -> [(&'static str, TestClient<impl Endpoint>); 2] {
        [
            (
                "administrator",
                api(&self.services, signed_in(&self.root)).await,
            ),
            (
                "admin token",
                api(&self.services, RequestAuthorization::AdminToken).await,
            ),
        ]
    }
}

async fn get(api: &TestClient<impl Endpoint>, path: &str) -> (StatusCode, Value) {
    let response = api
        .get(path)
        .header("X-Warpgate-Token", "any")
        .send()
        .await
        .0;
    let status = response.status();
    let body = response.into_body().into_string().await.unwrap();
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// The `field` of every entry of the list at `path`, sorted.
async fn list(api: &TestClient<impl Endpoint>, path: &str, field: &str) -> Vec<String> {
    let (status, body) = get(api, path).await;
    assert_eq!(status, StatusCode::OK, "{path}");
    let mut values: Vec<String> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry[field].as_str().unwrap().to_owned())
        .collect();
    values.sort();
    values
}

#[tokio::test]
async fn users_are_listed_when_in_sight() {
    let gateway = Gateway::new().await;
    let limited = gateway.limited().await;
    assert_eq!(
        list(&limited, "/users", "username").await,
        ["made", "reaches", "shared", "svc"]
    );
    assert_eq!(
        list(&limited, "/users?search=S", "username").await,
        ["reaches", "shared", "svc"]
    );
    for (caller, api) in gateway.unlimited().await {
        assert_eq!(
            list(&api, "/users", "username").await,
            [
                "gone",
                "made",
                "reaches",
                "root",
                "shared",
                "svc",
                "Élise Stranger"
            ],
            "{caller}"
        );
        assert_eq!(
            list(&api, "/users?search=strange", "username").await,
            ["Élise Stranger"],
            "{caller}"
        );
    }
}

#[tokio::test]
async fn an_exact_username_finds_anybody_by_id_and_name_only() {
    let gateway = Gateway::new().await;
    let limited = gateway.limited().await;
    let name_only = json!({
        "id": gateway.stranger.id,
        "username": "Élise Stranger",
        "description": "",
    });
    // `%C3%A9` is `é`: letter case makes no difference to a name.
    for search in ["%C3%89lise%20Stranger", "%C3%A9lise%20stranger"] {
        let (status, body) = get(&limited, &format!("/users?search={search}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(without_nulls(body), json!([name_only]), "{search}");
    }
    for search in ["lise%20Stranger", "Strange", "roo", "on"] {
        assert_eq!(
            list(&limited, &format!("/users?search={search}"), "username").await,
            Vec::<String>::new(),
            "{search}"
        );
    }
    // A pattern matches only what is listed anyway.
    assert_eq!(
        list(&limited, "/users?search=%25", "username").await,
        ["made", "reaches", "shared", "svc"]
    );
    assert_eq!(
        list(&limited, "/users?search=GONE", "username").await,
        ["gone"]
    );
    // A user in sight is found once, with everything.
    let (_, body) = get(&limited, "/users?search=shared").await;
    assert_eq!(body.as_array().unwrap().len(), 1);
    assert!(body[0]["credential_policy"].is_object());

    let stranger = format!("/users/{}", gateway.stranger.id);
    let (status, body) = get(&limited, &stranger).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(without_nulls(body), name_only);
    for user in [
        &gateway.acc,
        &gateway.made,
        &gateway.shared,
        &gateway.reaches,
    ] {
        let (status, body) = get(&limited, &format!("/users/{}", user.id)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["credential_policy"].is_object(), "{}", user.username);
    }

    for (caller, api) in gateway.unlimited().await {
        for body in [
            get(&api, &stranger).await.1,
            get(&api, "/users?search=lise%20stranger").await.1[0].clone(),
        ] {
            assert_eq!(body["description"], "works at night", "{caller}");
            assert_eq!(body["rate_limit_bytes_per_second"], 1000, "{caller}");
            assert_eq!(body["allowed_ip_ranges"], json!(["10.0.0.0/8"]), "{caller}");
            assert!(body["credential_policy"].is_object(), "{caller}");
        }
    }
}

/// `value` without the object fields that are null.
fn without_nulls(value: Value) -> Value {
    match value {
        Value::Array(entries) => entries.into_iter().map(without_nulls).collect(),
        Value::Object(fields) => fields
            .into_iter()
            .filter(|(_, field)| !field.is_null())
            .collect(),
        other => other,
    }
}

#[tokio::test]
async fn roles_and_their_members_are_shown_when_in_sight() {
    let gateway = Gateway::new().await;
    let limited = gateway.limited().await;
    assert_eq!(
        list(&limited, "/roles", "name").await,
        ["everyone", "team-a/ops"]
    );
    assert_eq!(
        list(&limited, "/roles?search=team", "name").await,
        ["team-a/ops"]
    );
    for (role, members) in [(&gateway.inside, "shared"), (&gateway.opens, "reaches")] {
        let (status, body) = get(&limited, &format!("/role/{}", role.id)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["name"], role.name.as_str());
        assert_eq!(
            list(&limited, &format!("/role/{}/users", role.id), "username").await,
            [members]
        );
    }
    let outside = format!("/role/{}", gateway.outside.id);
    assert_eq!(get(&limited, &outside).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        get(&limited, &format!("{outside}/users")).await.0,
        StatusCode::NOT_FOUND
    );

    for (caller, api) in gateway.unlimited().await {
        assert_eq!(
            list(&api, "/roles", "name").await,
            ["everyone", "team-a/ops", "team-b/ops"],
            "{caller}"
        );
        assert_eq!(get(&api, &outside).await.0, StatusCode::OK, "{caller}");
        assert_eq!(
            list(&api, &format!("{outside}/users"), "username").await,
            ["gone", "shared", "Élise Stranger"],
            "{caller}"
        );
    }
}

#[tokio::test]
async fn a_users_roles_are_shown_when_in_sight() {
    let gateway = Gateway::new().await;
    let limited = gateway.limited().await;
    let roles_of = |user: &User::Model| format!("/users/{}/roles", user.id);
    for (user, roles) in [
        (&gateway.shared, vec!["team-a/ops"]),
        (&gateway.reaches, vec!["everyone"]),
        // The revoked role; the list has always kept those.
        (&gateway.gone, vec!["team-a/ops"]),
        (&gateway.stranger, vec![]),
    ] {
        assert_eq!(list(&limited, &roles_of(user), "name").await, roles);
    }
    let one = |role: &Role::Model| format!("{}/{}", roles_of(&gateway.shared), role.id);
    assert_eq!(get(&limited, &one(&gateway.inside)).await.0, StatusCode::OK);
    assert_eq!(
        get(&limited, &one(&gateway.outside)).await.0,
        StatusCode::NOT_FOUND
    );
    // Who administers the gateway stays an answer: a caller that keeps a user
    // has to be able to warn about it.
    let admin_roles = format!("/users/{}/admin-roles", gateway.root.id);
    let builtin = list(&limited, &admin_roles, "name").await;
    assert_eq!(builtin.len(), 1);

    for (caller, api) in gateway.unlimited().await {
        assert_eq!(
            list(&api, &roles_of(&gateway.shared), "name").await,
            ["team-a/ops", "team-b/ops"],
            "{caller}"
        );
        assert_eq!(
            get(&api, &one(&gateway.outside)).await.0,
            StatusCode::OK,
            "{caller}"
        );
        assert_eq!(list(&api, &admin_roles, "name").await, builtin, "{caller}");
    }
}

#[tokio::test]
async fn admin_roles_and_who_holds_them_are_not_shown() {
    let gateway = Gateway::new().await;
    let limited = gateway.limited().await;
    let role = AdminRole::Entity::find()
        .one(&gateway.services.db)
        .await
        .unwrap()
        .unwrap();
    let one = format!("/admin-roles/{}", role.id);
    let members = format!("{one}/users");
    assert!(list(&limited, "/admin-roles", "name").await.is_empty());
    for path in [&one, &members] {
        assert_eq!(get(&limited, path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
    for (caller, api) in gateway.unlimited().await {
        assert_eq!(
            list(&api, "/admin-roles", "name").await,
            [role.name.as_str()],
            "{caller}"
        );
        assert_eq!(get(&api, &one).await.0, StatusCode::OK, "{caller}");
        assert_eq!(
            list(&api, &members, "username").await,
            ["root", "svc"],
            "{caller}"
        );
    }
}

#[tokio::test]
async fn gateway_wide_settings_are_refused() {
    let gateway = Gateway::new().await;
    let limited = gateway.limited().await;
    for path in ["/parameters", "/secret-backends/summary"] {
        assert_eq!(get(&limited, path).await.0, StatusCode::FORBIDDEN, "{path}");
        for (caller, api) in gateway.unlimited().await {
            assert_eq!(get(&api, path).await.0, StatusCode::OK, "{path}, {caller}");
        }
    }
}

#[tokio::test]
async fn stored_ssh_keys_are_listed_when_default_or_on_an_own_target() {
    let gateway = Gateway::new().await;
    let db = &gateway.services.db;
    for (label, is_default) in [
        ("default", true),
        ("on own target", false),
        ("on another target", false),
        ("unused", false),
    ] {
        insert_ssh_key(db, label, is_default).await;
    }
    let other = insert_ssh_target(db, "other", "10.0.0.2", None, None).await;
    let keys = SshClientKey::Entity::find().all(db).await.unwrap();
    for (target, label) in [
        (&gateway.own_target, "on own target"),
        (&other, "on another target"),
    ] {
        let key = keys.iter().find(|key| key.label == label).unwrap();
        let mut target = target.clone().into_active_model();
        target.options = Set(json!({
            "ssh": {"host": "h", "auth": {"kind": "PublicKey", "key_id": key.id}}
        }));
        target.update(db).await.unwrap();
    }
    assert_eq!(
        list(&gateway.limited().await, "/ssh/own-keys", "label").await,
        ["default", "on own target"]
    );
    for (caller, api) in gateway.unlimited().await {
        assert_eq!(
            list(&api, "/ssh/own-keys", "label").await,
            ["default", "on another target", "on own target", "unused"],
            "{caller}"
        );
    }
}

#[tokio::test]
async fn a_taken_hostname_names_only_a_target_of_the_caller() {
    let gateway = Gateway::new().await;
    let db = &gateway.services.db;
    for (name, host, creator) in [
        ("theirs", "theirs.example.com", None),
        ("mine", "mine.example.com", Some(gateway.acc.id)),
        ("moving", "moving.example.com", Some(gateway.acc.id)),
    ] {
        let mut target = insert_target(db, name).await.into_active_model();
        target.options = Set(json!({"http": {"url": "http://h", "external_host": host}}));
        target.creator_user_id = Set(creator);
        target.update(db).await.unwrap();
    }
    let moving = Target::Entity::find().all(db).await.unwrap();
    let moving = moving.iter().find(|t| t.name == "moving").unwrap().id;

    async fn answers(
        api: &TestClient<impl Endpoint>,
        moving: warpgate_common::TargetId,
        host: &str,
    ) -> [String; 2] {
        let body = |name: &str| {
            json!({
                "name": name,
                "options": {"kind": "Http", "url": "http://h", "external_host": host, "headers": {},
                    "tls": {"mode": "Preferred", "verify": true}},
                "ticket_requests_disabled": false,
                "ticket_require_approval": false,
                "require_approval": false,
            })
        };
        let mut texts = vec![];
        for request in [
            api.post("/targets").body_json(&body("new")),
            api.put(format!("/targets/{moving}"))
                .body_json(&body("moving")),
        ] {
            let response = request.header("X-Warpgate-Token", "any").send().await.0;
            let status = response.status();
            let text = response.into_body().into_string().await.unwrap();
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
            texts.push(text);
        }
        texts.try_into().unwrap()
    }

    let limited = gateway.limited().await;
    for text in answers(&limited, moving, "theirs.example.com").await {
        assert!(
            text.contains("another target") && !text.contains("theirs`"),
            "{text}"
        );
    }
    for text in answers(&limited, moving, "mine.example.com").await {
        assert!(text.contains("target `mine`"), "{text}");
    }
    for (caller, api) in gateway.unlimited().await {
        for text in answers(&api, moving, "theirs.example.com").await {
            assert!(text.contains("target `theirs`"), "{caller}: {text}");
        }
    }
}

#[tokio::test]
async fn an_expired_role_puts_nobody_in_sight() {
    let gateway = Gateway::new().await;
    let db = &gateway.services.db;
    let (stranger, inside) = (gateway.stranger.id, gateway.inside.id);
    let ended = OffsetDateTime::now_utc() - time::Duration::hours(1);
    UserRoleAssignment::Entity::idempotent_grant(db, stranger, inside, Some(ended))
        .await
        .unwrap();
    let limited = gateway.limited().await;
    assert_eq!(
        list(&limited, "/users", "username").await,
        ["made", "reaches", "shared", "svc"]
    );
    let (_, body) = get(&limited, &format!("/users/{stranger}")).await;
    assert_eq!(body["description"], "");
}

/// The answer to a request to give or change a role until `expires_at`.
async fn give(
    api: &TestClient<impl Endpoint>,
    method: Method,
    path: &str,
    expires_at: Option<OffsetDateTime>,
) -> StatusCode {
    let expires_at = expires_at.map(|at| at.format(&Rfc3339).unwrap());
    api.request(method, path)
        .header("X-Warpgate-Token", "any")
        .body_json(&json!({ "expires_at": expires_at }))
        .send()
        .await
        .0
        .status()
}

#[tokio::test]
async fn a_role_is_given_with_an_expiry_ahead() {
    let gateway = Gateway::new().await;
    let path = format!("/users/{}/roles/{}", gateway.stranger.id, gateway.inside.id);
    let hour = time::Duration::hours(1);
    let ended = Some(OffsetDateTime::now_utc() - hour);
    let ahead = Some(OffsetDateTime::now_utc() + hour);

    let limited = gateway.limited().await;
    let status = give(&limited, Method::POST, &path, ended).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(&limited, &path).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let status = give(&limited, Method::POST, &path, ahead).await;
    assert_eq!(status, StatusCode::CREATED);
    let status = give(&limited, Method::PUT, &path, ended).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for expires_at in [ahead, None] {
        let status = give(&limited, Method::PUT, &path, expires_at).await;
        assert_eq!(status, StatusCode::OK);
    }
    for (caller, api) in gateway.unlimited().await {
        let status = give(&api, Method::PUT, &path, ended).await;
        assert_eq!(status, StatusCode::OK, "{caller}");
        let status = give(&api, Method::POST, &path, ended).await;
        assert_eq!(status, StatusCode::CREATED, "{caller}");
    }
}

#[tokio::test]
async fn a_target_that_moves_takes_its_known_host_keys_along() {
    // Who moves the target, the host of another target that stays, what
    // changes, and whether the key is still known.
    for (limited, sibling, host, port, known) in [
        (true, None, "10.0.0.9", 22, false),
        (true, None, "vm-1", 2222, false),
        (true, None, "vm-1", 22, true),
        (true, Some("vm-1"), "10.0.0.9", 22, true),
        (true, Some("VM-1."), "10.0.0.9", 22, false),
        (false, None, "10.0.0.9", 22, true),
    ] {
        let gateway = Gateway::new().await;
        let db = &gateway.services.db;
        insert_ssh_key(db, "default", true).await;
        let moving = insert_ssh_target(db, "moving", "vm-1", None, Some(gateway.acc.id)).await;
        if let Some(sibling) = sibling {
            insert_ssh_target(db, "sibling", sibling, None, None).await;
        }
        KnownHost::ActiveModel {
            id: Set(Uuid::new_v4()),
            host: Set("vm-1".into()),
            port: Set(22),
            key_type: Set("ssh-ed25519".into()),
            key_base64: Set("AAAA".into()),
        }
        .insert(db)
        .await
        .unwrap();

        let caller = if limited { &gateway.acc } else { &gateway.root };
        let response = api(&gateway.services, signed_in(caller))
            .await
            .put(format!("/targets/{}", moving.id))
            .header("X-Warpgate-Token", "any")
            .body_json(&json!({
                "name": "renamed",
                "options": {"kind": "Ssh", "host": host, "port": port, "username": "root",
                    "auth": {"kind": "PublicKey"}},
                "ticket_requests_disabled": false,
                "ticket_require_approval": false,
                "require_approval": false,
            }))
            .send()
            .await
            .0;
        let status = response.status();
        let text = response.into_body().into_string().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{text}");
        let left = KnownHost::Entity::find().all(db).await.unwrap().len();
        assert_eq!(
            left == 1,
            known,
            "limited: {limited}, sibling: {sibling:?}, to {host}:{port}"
        );
    }
}
