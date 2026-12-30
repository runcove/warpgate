//! For tests (this crate's, and others' through the `test-util` feature): run
//! code that waits on timers and on the database without the real wait.

use std::time::Duration;

use sea_orm::{ConnectionTrait, DatabaseConnection};

/// Runs `task` to its end on a paused clock that moves only between
/// database round trips. Left to itself, a paused clock jumps to the next
/// timer while the database thread works, which would time out its
/// queries; a blocking task that is running prevents that.
///
/// # Panics
///
/// If the task panics or is not done after five minutes of the paused clock,
/// or a database round trip fails.
#[allow(clippy::unwrap_used)]
pub async fn run_on_paused_clock<T: Send + 'static>(
    db: &DatabaseConnection,
    task: impl Future<Output = T> + Send + 'static,
) -> T {
    let (done, wait) = std::sync::mpsc::channel::<()>();
    tokio::time::pause();
    let blocking = tokio::task::spawn_blocking(move || wait.recv());
    let task = tokio::spawn(task);
    for _ in 0..3000 {
        if task.is_finished() {
            break;
        }
        db.execute_unprepared("SELECT 1").await.unwrap();
        tokio::time::advance(Duration::from_millis(100)).await;
    }
    assert!(task.is_finished(), "still running after five minutes");
    tokio::time::resume();
    drop(done);
    let _ = blocking.await;
    task.await.unwrap()
}
