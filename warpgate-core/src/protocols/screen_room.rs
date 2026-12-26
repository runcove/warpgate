//! What the screen kept of a terminal takes, and where that is counted.

use super::terminal_screen::BoundedParser;

/// One character cell.
const CELL_COST: usize = 32;

/// What a row takes besides its cells: its entry in the list of rows, which may
/// have twice the room it needs, and its allocation.
const ROW_COST: usize = 96;

/// What a screen takes: the main one and the alternate one, which the emulator
/// makes once it is used.
pub(super) const fn cost(rows: usize, row_room: usize, most_rows: usize) -> usize {
    size_of::<BoundedParser>() + 2 * (rows * row_room * CELL_COST + most_rows * ROW_COST)
}

/// The room of a row with room for `room` cells once it holds `cells`: one that
/// has to grow gets at least twice what it had.
pub(super) fn grown(room: usize, cells: usize) -> usize {
    if cells > room {
        cells.max(2 * room)
    } else {
        room
    }
}

/// Where the memory of a [`super::TerminalScreen`] is counted. The screen holds it for
/// as long as it lasts; dropping it gives back what it counts.
pub trait ScreenRoom: Send + Sync {
    /// Counts `bytes` in place of what it did; changes nothing, and returns
    /// `false`, when there is no room for them.
    fn resize(&mut self, bytes: usize) -> bool;
}

/// For a screen that counts for no one.
pub(super) struct Uncounted;

impl ScreenRoom for Uncounted {
    fn resize(&mut self, _: usize) -> bool {
        true
    }
}
