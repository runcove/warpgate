//! Which host keys are stored once they were accepted while connecting, when a
//! limited account created the target, and which connections are refused
//! before that.

use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use warpgate_common::{SshClientKeyId, SshTargetPublicKeyAuth};
use warpgate_core::resources::{Actor, targets};
use warpgate_db_entities::{AdminRole, KnownHost, SshClientKey, UserAdminRoleAssignment};

use super::*;

/// How often the key of the target is stored after `user` has opened its shell.
async fn stored_after_connecting(node: &Node, user: usize) -> u64 {
    stored_after(node, &node.connect(user).await).await
}

/// The same for a client that is signed in.
async fn stored_after(node: &Node, client: &Client) -> u64 {
    let _shell = client.terminal().await;
    wait_until("the shell started", || node.world.typed().is_some()).await;
    KnownHost::Entity::find()
        .count(&node.services.db)
        .await
        .unwrap()
}

/// A node that accepts new host keys, where the user 1 created the target.
/// `limited` lists that user, and `shared` puts an administrator's target at
/// the same address.
async fn node(limited: bool, shared: bool) -> Node {
    node_with(SshHostKeyVerificationMode::AutoAccept, limited, shared).await
}

async fn node_with(mode: SshHostKeyVerificationMode, limited: bool, shared: bool) -> Node {
    let node = Node::start_with(mode).await;
    let db = &node.services.db;
    let (creator, id, _) = &node.users[1];
    if limited {
        let mut config = node.services.config.lock().await;
        let prefixes = &mut config.store.http.access_role_name_prefixes;
        prefixes.insert(creator.to_uppercase(), "team-a/".into());
    }
    Target::ActiveModel {
        id: Set(node.target_id),
        creator_user_id: Set(Some(*id)),
        ..Default::default()
    }
    .update(db)
    .await
    .unwrap();
    if shared {
        Target::ActiveModel {
            id: Set(TargetId(Uuid::new_v4())),
            name: Set("another".into()),
            description: Set(String::new()),
            kind: Set(TargetKind::Ssh),
            options: Set(serde_json::to_value(TargetOptions::Ssh(node.target.clone())).unwrap()),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
    }
    node
}

#[tokio::test]
async fn an_accepted_host_key_is_stored() {
    for (limited, shared) in [(false, false), (false, true), (true, false)] {
        let node = node(limited, shared).await;
        let stored = stored_after_connecting(&node, 0).await;
        assert_eq!(stored, 1, "limited: {limited}, shared: {shared}");
    }
}

#[tokio::test]
async fn a_host_key_that_matters_to_others_is_accepted_but_not_stored() {
    // Whoever connects: the account itself or a user of its target.
    for user in [0, 1] {
        let node = node(true, true).await;
        assert_eq!(stored_after_connecting(&node, user).await, 0);
    }
}

#[tokio::test]
async fn an_administrator_stores_no_host_key_that_matters_to_others_either() {
    // Nor does a ticket: the account can issue one in the administrator's name.
    for ticket in [false, true] {
        let node = node(true, true).await;
        let db = &node.services.db;
        let role = AdminRole::Entity::find()
            .filter(AdminRole::Column::ConfigEdit.eq(true))
            .one(db)
            .await
            .unwrap()
            .unwrap();
        UserAdminRoleAssignment::ActiveModel {
            user_id: Set(node.users[0].1),
            admin_role_id: Set(role.id),
        }
        .insert(db)
        .await
        .unwrap();
        let client = if ticket {
            node.connect_with_ticket(0).await
        } else {
            node.connect(0).await
        };
        assert_eq!(stored_after(&node, &client).await, 0, "ticket: {ticket}");
    }
}

/// Reads what the terminal shows until it holds `text`.
async fn shown(terminal: &mut ClientChannel, text: &str) -> String {
    let mut screen = String::new();
    within(text, async {
        while !screen.contains(text) {
            match terminal.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    screen.push_str(&String::from_utf8_lossy(&data));
                }
                Some(_) => {}
                None => panic!("the terminal ended after {screen:?}"),
            }
        }
    })
    .await;
    screen
}

#[tokio::test]
async fn a_host_key_accepted_after_the_target_has_gone_is_not_stored() {
    // Deleted, or moved to another address, while the question was open.
    for deleted in [true, false] {
        let node = node_with(SshHostKeyVerificationMode::Prompt, true, false).await;
        let db = &node.services.db;
        let client = node.connect(0).await;
        let mut terminal = client.terminal().await;
        shown(&mut terminal, "Trust this key?").await;
        if deleted {
            let _ = targets::delete(db, Actor::Admin, node.target_id)
                .await
                .unwrap();
        } else {
            let mut moved = node.target.clone();
            moved.host = "localhost".into();
            Target::ActiveModel {
                id: Set(node.target_id),
                options: Set(serde_json::to_value(TargetOptions::Ssh(moved)).unwrap()),
                ..Default::default()
            }
            .update(db)
            .await
            .unwrap();
        }
        terminal.data(&b"y"[..]).await.unwrap();
        wait_until("the shell started", || node.world.typed().is_some()).await;
        let stored = KnownHost::Entity::find().count(db).await.unwrap();
        assert_eq!(stored, 0, "deleted: {deleted}");
    }
}

/// Stores an SSH client key, one of the default ones or not.
async fn client_key(node: &Node, is_default: bool) -> SshClientKeyId {
    let id = SshClientKeyId(Uuid::new_v4());
    let key = random_key();
    let pem = key.to_openssh(russh::keys::ssh_key::LineEnding::LF);
    SshClientKey::ActiveModel {
        id: Set(id),
        label: Set(id.to_string()),
        secret_key: Set(pem.unwrap().parse().unwrap()),
        public_key: Set(key.public_key().to_openssh().unwrap()),
        is_default: Set(is_default),
        provider: Set(None),
    }
    .insert(&node.services.db)
    .await
    .unwrap();
    id
}

/// Lets the target `id` be `options`.
async fn set_options(node: &Node, id: TargetId, options: TargetSSHOptions) {
    Target::ActiveModel {
        id: Set(id),
        options: Set(serde_json::to_value(TargetOptions::Ssh(options)).unwrap()),
        ..Default::default()
    }
    .update(&node.services.db)
    .await
    .unwrap();
}

fn with_key(options: &TargetSSHOptions, key_id: Option<SshClientKeyId>) -> TargetSSHOptions {
    TargetSSHOptions {
        auth: SSHTargetAuth::PublicKey(SshTargetPublicKeyAuth { key_id }),
        ..options.clone()
    }
}

const NOT_ADDED: &str = "its host key has to be added";

#[tokio::test]
async fn a_stored_credential_waits_for_a_known_host_key() {
    for mode in [
        SshHostKeyVerificationMode::Prompt,
        SshHostKeyVerificationMode::AutoAccept,
    ] {
        // Whoever connects: a user of the target or the account itself.
        for user in [0, 1] {
            let node = node_with(mode, true, false).await;
            let key = client_key(&node, false).await;
            set_options(&node, node.target_id, with_key(&node.target, Some(key))).await;
            let client = node.connect(user).await;
            let mut terminal = client.terminal().await;
            shown(&mut terminal, NOT_ADDED).await;
            assert_eq!(node.world.logins.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn a_stored_credential_is_used_once_the_host_key_is_known() {
    let node = node(true, false).await;
    // Learned while the target still used the default keys.
    client_key(&node, true).await;
    set_options(&node, node.target_id, with_key(&node.target, None)).await;
    assert_eq!(stored_after_connecting(&node, 0).await, 1);
    let key = client_key(&node, false).await;
    set_options(&node, node.target_id, with_key(&node.target, Some(key))).await;
    *node.world.typed.lock().unwrap() = None;
    assert_eq!(stored_after_connecting(&node, 0).await, 1);
    assert_eq!(node.world.logins.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_new_machine_with_the_default_keys_connects_as_before() {
    let node = node_with(SshHostKeyVerificationMode::Prompt, true, false).await;
    client_key(&node, true).await;
    set_options(&node, node.target_id, with_key(&node.target, None)).await;
    let client = node.connect(0).await;
    let mut terminal = client.terminal().await;
    shown(&mut terminal, "Trust this key?").await;
    terminal.data(&b"y"[..]).await.unwrap();
    wait_until("the shell started", || node.world.typed().is_some()).await;
    let known = KnownHost::Entity::find().count(&node.services.db).await;
    assert_eq!(known.unwrap(), 1);
}

#[tokio::test]
async fn a_stored_credential_of_anybody_else_connects_as_before() {
    // No account is listed, or the listed one did not create the target.
    for listed in [false, true] {
        let node = node(listed, false).await;
        if listed {
            Target::ActiveModel {
                id: Set(node.target_id),
                creator_user_id: Set(Some(node.users[0].1)),
                ..Default::default()
            }
            .update(&node.services.db)
            .await
            .unwrap();
        }
        let key = client_key(&node, false).await;
        set_options(&node, node.target_id, with_key(&node.target, Some(key))).await;
        assert_eq!(stored_after_connecting(&node, 0).await, 1);
    }
}

#[tokio::test]
async fn a_jump_host_with_a_stored_credential_waits_for_a_known_host_key() {
    // Which of the two hops has the credential.
    for on_jump_host in [true, false] {
        let node = node(true, false).await;
        client_key(&node, true).await;
        let key = client_key(&node, false).await;
        let far = World::new();
        let far_port = start_target(far.clone()).await;
        let jump_host = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(jump_host),
            name: Set("jump".into()),
            description: Set(String::new()),
            kind: Set(TargetKind::Ssh),
            options: Set(serde_json::Value::Null),
            creator_user_id: Set(Some(node.users[1].1)),
            ..Default::default()
        }
        .insert(&node.services.db)
        .await
        .unwrap();
        let near = with_key(&node.target, on_jump_host.then_some(key));
        set_options(&node, jump_host, near).await;
        let behind = with_key(&node.target, (!on_jump_host).then_some(key));
        let behind = TargetSSHOptions {
            port: far_port,
            jump_host: Some(jump_host),
            ..behind
        };
        set_options(&node, node.target_id, behind).await;

        let client = node.connect(0).await;
        let mut terminal = client.terminal().await;
        shown(&mut terminal, NOT_ADDED).await;

        let logins = [&node.world, &far].map(|world| world.logins.load(Ordering::SeqCst));
        assert_eq!(logins, [usize::from(!on_jump_host), 0]);
    }
}

#[tokio::test]
async fn the_question_says_when_the_key_is_not_stored() {
    for shared in [false, true] {
        let node = node_with(SshHostKeyVerificationMode::Prompt, true, shared).await;
        let client = node.connect(0).await;
        let mut terminal = client.terminal().await;
        let screen = shown(&mut terminal, "Trust this key?").await;
        assert_eq!(screen.contains("It will not be stored"), shared, "{screen}");
    }
}
