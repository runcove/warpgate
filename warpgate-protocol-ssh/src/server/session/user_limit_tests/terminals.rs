//! The screens kept of a terminal count for the user: the one its commands are
//! read from, and the one its recording makes snapshots of.

use super::super::recording_tests::set_recordings_enabled;
use super::*;
use crate::client::CHANNEL_OUTPUT_COST;
use crate::server::CHANNEL_INPUT_COST;

/// The two screens of a terminal, 32 bytes a cell.
const fn screens(cols: usize, rows: usize) -> usize {
    2 * cols * rows * 32
}

/// Waits until about `screens` bytes are `taken`: besides its cells a screen
/// takes little, and requests count for a moment.
async fn about(screens: usize, taken: impl Fn() -> usize) {
    let expected = screens..screens + screens / 20 + 8 * KIB;
    let counted = wait_until("", || expected.contains(&taken()));
    within(&format!("{screens} bytes are counted"), counted).await;
}

fn undetected() -> usize {
    logged("Commands are not detected")
}

/// How often a message that starts like this was logged.
fn logged(start: &str) -> usize {
    log_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|values| values.get("message").is_some_and(|m| m.starts_with(start)))
        .count()
}

/// A terminal's screens count while it is open, at the size it has.
#[tokio::test]
async fn the_screens_of_a_terminal_count() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let client = node.connect(0).await;
    drop(client.open().await.unwrap());
    let without = memory.used().0;
    let terminal = client.terminal().await;
    let channel = without - CONNECTION_COST;
    let taken = || memory.used().0 - without - channel;
    about(screens(80, 24), taken).await;

    terminal.window_change(1024, 1000, 0, 0).await.unwrap();
    client.handled().await;
    about(screens(1024, 256), taken).await;
    terminal.close().await.unwrap();
    wait_until("the screens came back", || memory.used().0 == without).await;

    let _large = client.terminal_of(250, 70).await;
    about(screens(250, 70), taken).await;
    client.vanish();
    wait_until("all came back", || memory.used() == (0, 0)).await;
}

/// Without room for its screens a terminal works all the same, and the log
/// says that its commands are not detected: when it starts and when it grows.
#[tokio::test]
async fn a_terminal_without_room_for_screens_goes_on() {
    let node = Node::start().await;
    let memory = node.memory(0);
    let client = node.connect(0).await;
    let logged = undetected();
    let works = async |channel: &ClientChannel, typed: &'static [u8]| {
        channel.data(typed).await.unwrap();
        let arrived = || node.world.typed().is_some_and(|t| t.ends_with(typed));
        within("the shell gets the input", wait_until("", arrived)).await;
    };

    let small = client.terminal().await;
    works(&small, b"one").await;
    assert_eq!(undetected(), logged);
    // Room for a channel, and for nothing else.
    let mut others = memory.budgets().0.share();
    take_all(&mut others);
    others.shrink_to(others.amount() - 300 * KIB);
    let before = memory.used().0;
    small.window_change(1024, 500, 0, 0).await.unwrap();
    client.handled().await;
    assert_eq!(undetected(), logged + 1);
    assert!(memory.used().0 < before, "its screens are gone");
    works(&small, b"two").await;
    small.window_change(80, 24, 0, 0).await.unwrap();
    client.handled().await;
    works(&small, b"three").await;
    assert_eq!(undetected(), logged + 1, "said once for a terminal");

    let large = client.terminal_of(1024, 500).await;
    assert_eq!(undetected(), logged + 2);
    works(&large, b"four").await;
}

/// The menu goes on being drawn for a client that reads, frame after frame.
#[tokio::test]
async fn the_menu_is_drawn_anew_for_each_size() {
    let node = Node::start().await;
    let client = node.connect_as(node.users[0].0.clone(), 0).await;
    let mut terminal = client.terminal().await;
    shows(&mut terminal, "box").await;
    for cols in 100..110 {
        terminal.window_change(cols, 24, 0, 0).await.unwrap();
        shows(&mut terminal, "box").await;
    }
}

/// A recorded terminal has two copies of its screen, and both count, at the size
/// it has. A recorded command without a terminal has none.
#[tokio::test]
async fn the_screen_of_a_recording_counts() {
    let node = Node::start().await;
    set_recordings_enabled(&node.services.db, true).await;
    let memory = node.memory(0);
    let client = node.connect(0).await;
    let command = client.run("stay").await.unwrap();
    client.handled().await;
    let without = memory.used().0;
    let channel = without - CONNECTION_COST;
    assert!(channel < CHANNEL_INPUT_COST + CHANNEL_OUTPUT_COST + 8 * KIB);

    let terminal = client.terminal().await;
    let taken = || memory.used().0 - without - channel;
    about(2 * screens(80, 24), taken).await;
    terminal.window_change(1024, 1000, 0, 0).await.unwrap();
    client.handled().await;
    about(2 * screens(1024, 256), taken).await;
    terminal.close().await.unwrap();
    wait_until("the screens came back", || memory.used().0 <= without).await;

    // Without room for them the terminal and its recording go on.
    let mut others = memory.budgets().0.share();
    take_all(&mut others);
    others.shrink_to(others.amount() - 300 * KIB);
    let unseen = || logged("The recording of this terminal goes on without snapshots");
    let before = unseen();
    let large = client.terminal_of(1024, 500).await;
    assert_eq!(unseen(), before + 1);
    large.data(&b"typed"[..]).await.unwrap();
    let arrived = || node.world.typed().is_some_and(|t| t.ends_with(b"typed"));
    within("the shell gets the input", wait_until("", arrived)).await;
    drop(command);
    client.vanish();
}
