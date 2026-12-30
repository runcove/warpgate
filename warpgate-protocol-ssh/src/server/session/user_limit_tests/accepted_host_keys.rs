//! Which host keys are stored once they were accepted while connecting, when a
//! limited account created the target.

use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use warpgate_core::resources::{Actor, targets};
use warpgate_db_entities::{AdminRole, KnownHost, UserAdminRoleAssignment};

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
