use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

use super::screen_room::{ScreenRoom, Uncounted, cost, grown};

/// The largest size a screen is kept at, about as many rows as a
/// high-resolution display has at its smallest print. Commands are read across
/// wrapped lines, so the width is more than any display's.
pub const MAX_TERMINAL_COLS: u16 = 1024;
pub const MAX_TERMINAL_ROWS: u16 = 256;

pub const fn sane_terminal_size(cols: u16, rows: u16) -> (u16, u16) {
    (
        if cols < 2 {
            80
        } else if cols > MAX_TERMINAL_COLS {
            MAX_TERMINAL_COLS
        } else {
            cols
        },
        if rows < 2 {
            24
        } else if rows > MAX_TERMINAL_ROWS {
            MAX_TERMINAL_ROWS
        } else {
            rows
        },
    )
}

/// The work of the emulator is counted in cells it touches, a few nanoseconds
/// each. Few bytes can ask for a lot of it: four clear a whole screen.
///
/// After so much of it, what a largest screen has and about a millisecond, the
/// other tasks of the thread get their turn.
const SLICE_WORK: u64 = 262_144;

/// What a screen may take at once: about half a second.
const MOST_WORK: u64 = 1 << 27;

/// What it gets back in a microsecond: a fiftieth of a processor or so, enough to
/// clear a screen of 480 columns by 130 rows 60 times a second.
const WORK_PER_MICROSECOND: u64 = 4;

/// What each byte of output allows for. Text, however long, stays below it, and
/// so do the redraws of common programs: they send more than they clear.
const WORK_PER_BYTE: u64 = 128;

/// What a byte costs whatever it is.
const BYTE_WORK: u64 = 8;

/// The work a screen may still take.
struct Allowance {
    left: u64,
    refilled: Instant,
}

impl Allowance {
    fn new() -> Self {
        Self {
            left: MOST_WORK,
            refilled: Instant::now(),
        }
    }

    /// Takes `work`, done for `bytes` of output; `false` when it was too much.
    fn spend(&mut self, work: u64, bytes: usize) -> bool {
        let now = Instant::now();
        let micros = now.duration_since(self.refilled).as_micros() as u64;
        self.refilled = now;
        let left = self
            .left
            .saturating_add(micros.saturating_mul(WORK_PER_MICROSECOND))
            .saturating_add((bytes as u64).saturating_mul(WORK_PER_BYTE))
            .min(MOST_WORK)
            .checked_sub(work);
        self.left = left.unwrap_or(0);
        left.is_some()
    }
}

/// Why a screen no longer is what the client sees. It is to be dropped then.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScreenLoss {
    #[error("there is no room for the screen")]
    NoRoom,
    #[error("following what is shown on the screen takes too much work")]
    TooMuchWork,
    #[error("the terminal emulator failed")]
    Failed,
}

/// Calls the emulator, which panics on some output: at half of a wide character,
/// for example, that a smaller size left in the last column. Its screen can be
/// in any state then, and must not be used any more.
fn caught<T>(call: impl FnOnce() -> T) -> Result<T, ScreenLoss> {
    catch_unwind(AssertUnwindSafe(call)).map_err(|_| ScreenLoss::Failed)
}

/// Where the output is in an escape sequence, as far as it matters here. Other
/// strings than an operating system command, and other sequences than a control
/// sequence, are like text: they too only end before the next escape.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Sequence {
    #[default]
    Text,
    Escape,
    /// `ESC [`: `count` is its first parameter, still being read if `first`, and
    /// `param` the one being read. `screens` is how many of those before switch
    /// to an empty screen in a private sequence that sets modes.
    /// `plain` until it turns out to be one of the private sequences.
    Control {
        count: u16,
        first: bool,
        param: u16,
        screens: u8,
        plain: bool,
    },
    /// `ESC ]`, a window's title for example.
    SystemCommand,
}

impl Sequence {
    /// Follows the emulator's parser.
    const fn next(self, byte: u8) -> Self {
        match (self, byte) {
            (_, 0x1b) => Self::Escape,
            (Self::Text, _) | (_, 0x18 | 0x1a) => Self::Text,
            (Self::Escape, b'[') => Self::Control {
                count: 0,
                first: true,
                param: 0,
                screens: 0,
                plain: true,
            },
            (Self::Escape, b']') => Self::SystemCommand,
            (Self::Escape, 0x20..=0x7e)
            | (Self::Control { .. }, 0x40..=0x7e)
            | (Self::SystemCommand, 0x07) => Self::Text,
            (
                Self::Control {
                    count,
                    first,
                    param,
                    screens,
                    plain,
                },
                b'0'..=b'9',
            ) => {
                let param = param
                    .saturating_mul(10)
                    .saturating_add((byte - b'0') as u16);
                Self::Control {
                    count: if first { param } else { count },
                    first,
                    param,
                    screens,
                    plain,
                }
            }
            (
                Self::Control {
                    count,
                    param,
                    screens,
                    plain,
                    ..
                },
                b':' | b';',
            ) => Self::Control {
                count,
                first: false,
                param: 0,
                screens: screens.saturating_add(empty_screens(param)),
                plain,
            },
            (
                Self::Control {
                    count,
                    first,
                    param,
                    screens,
                    ..
                },
                0x20..=0x2f | 0x3c..=0x3f,
            ) => Self::Control {
                count,
                first,
                param,
                screens,
                plain: false,
            },
            (same, _) => same,
        }
    }

    /// The most work `byte`, coming after this, is on a screen of `(rows, cols)`,
    /// besides what every byte costs.
    fn work(self, byte: u8, (rows, cols): (u64, u64)) -> u64 {
        // A line that scrolls in: its cells, and the list of rows moves up. What
        // moves the cursor to the right can make the next character do that.
        let line = rows + cols;
        let screen = rows * cols;
        match (self, byte) {
            (Self::SystemCommand, _) => 0,
            (_, 0x0a..=0x0c) | (Self::Escape, b'M' | b'8') => line,
            (Self::Escape, b'c') => screen,
            (
                Self::Control {
                    count,
                    param,
                    screens,
                    plain,
                    ..
                },
                _,
            ) => {
                let count = u64::from(count);
                match (byte, plain) {
                    (b'J', _) => screen,
                    (b'K', _) => cols,
                    (b'h', false) => {
                        // The emulator takes 32 parameters.
                        let screens = screens.saturating_add(empty_screens(param)).min(32);
                        u64::from(screens) * screen
                    }
                    (b'C' | b'G' | b'H', true) | (b'l', false) => line,
                    // One by one, each moving the rest of a row that grows.
                    (b'@', true) => {
                        let count = count.clamp(1, cols);
                        count * (cols + count)
                    }
                    (b'P', true) => count.clamp(1, cols) * cols,
                    (b'X', true) => count.clamp(1, cols),
                    (b'L' | b'M' | b'S' | b'T', true) => count.clamp(1, rows) * line,
                    _ => 0,
                }
            }
            _ => 0,
        }
    }

    /// Passes `data` on to `write` for a screen of `(rows, cols)`, without
    /// operating system commands, and with at most as many cells or lines
    /// inserted as the screen has, which does the same as more. It stops once that
    /// was `most` work, and returns how many bytes it took and their work; `None`
    /// when `make_room` found none.
    fn filter(
        &mut self,
        (rows, cols): (u16, u16),
        data: &[u8],
        most: u64,
        mut make_room: impl FnMut(usize) -> bool,
        mut write: impl FnMut(&[u8]),
    ) -> Option<(usize, u64)> {
        let size = (u64::from(rows), u64::from(cols));
        // With its part of the line that scrolls in once a row is full.
        let byte_work = BYTE_WORK + (size.0 + size.1) / size.1.max(1);
        let mut work: u64 = 0;
        // Where what was not yet written begins.
        let mut start = 0;
        for (at, &byte) in data.iter().enumerate() {
            let before = *self;
            *self = before.next(byte);
            work = work.saturating_add(byte_work + before.work(byte, size));
            match (before, *self) {
                (Self::SystemCommand, Self::SystemCommand) => {
                    write(data.get(start..at).unwrap_or_default());
                    start = at.saturating_add(1);
                }
                (
                    Self::Control {
                        count, plain: true, ..
                    },
                    Self::Text,
                ) if matches!(byte, b'@' | b'L' | b'T') => {
                    let most = if byte == b'@' { cols } else { rows };
                    let cells = usize::from(cols) + usize::from(count.clamp(1, most));
                    if byte == b'@' && !make_room(cells) {
                        return None;
                    }
                    if count > most {
                        write(data.get(start..at).unwrap_or_default());
                        start = at;
                        // Cancels the sequence, and starts it anew.
                        write(format!("\x18\x1b[{most}").as_bytes());
                    }
                }
                _ => {}
            }
            if work >= most {
                let taken = at.saturating_add(1);
                write(data.get(start..taken).unwrap_or_default());
                return Some((taken, work));
            }
        }
        write(data.get(start..).unwrap_or_default());
        Some((data.len(), work))
    }
}

/// How many times setting the private mode `param` clears or makes a screen.
const fn empty_screens(param: u16) -> u8 {
    matches!(param, 47 | 1049) as u8
}

/// The terminal emulator, kept from holding more than its screen for whoever
/// writes the output: it would collect an operating system command until it
/// ends, and insert as many cells or lines as a sequence says, one by one, a row
/// keeping the room for them. What it shows is the same.
pub(super) struct BoundedParser {
    parser: vt100::Parser,
    sequence: Sequence,
}

impl BoundedParser {
    fn new(cols: u16, rows: u16) -> Self {
        Self {
            parser: vt100::Parser::new(rows, cols, 0),
            sequence: Sequence::default(),
        }
    }

    fn screen(&self) -> &vt100::Screen {
        self.parser.screen()
    }

    fn set_size(&mut self, cols: u16, rows: u16) {
        self.parser.screen_mut().set_size(rows, cols);
    }

    /// Writes `data` to the screen, up to where that was `most` work, and returns
    /// how many bytes that were and their work. Before cells are inserted into a
    /// row `make_room` gets how many it will hold for a moment, at most twice the
    /// screen's width. If it returns `false`, the rest of `data` is dropped, and
    /// this returns `None`.
    fn process(
        &mut self,
        data: &[u8],
        most: u64,
        make_room: impl FnMut(usize) -> bool,
    ) -> Option<(usize, u64)> {
        let size = self.parser.screen().size();
        self.sequence.filter(size, data, most, make_room, |bytes| {
            self.parser.process(bytes);
        })
    }
}

/// Headless VT that can make snapshots. The target chooses what is written to
/// it and the client its size, so it holds no more than is counted for it: its
/// cells, whose room grows in known steps ([`BoundedParser`]). It also takes no
/// more work than its [`Allowance`]. A method that returns a [`ScreenLoss`] leaves
/// a screen that no longer is what the client sees.
pub struct TerminalScreen {
    parser: BoundedParser,
    /// The cells the longest row has room for: rows keep the room they had.
    row_room: usize,
    /// The most rows there were.
    most_rows: usize,
    room: Box<dyn ScreenRoom>,
    allowance: Allowance,
    /// The work since other tasks last had their turn.
    unyielded: u64,
}

impl Default for TerminalScreen {
    fn default() -> Self {
        Self::new(80, 24)
    }
}

impl TerminalScreen {
    /// A screen that counts for no one.
    pub fn new(cols: u16, rows: u16) -> Self {
        let (cols, rows) = sane_terminal_size(cols, rows);
        Self::of_size(cols, rows, Box::new(Uncounted))
    }

    /// A screen counted in `room`; `None` when that has no room for it.
    pub fn counted(cols: u16, rows: u16, mut room: Box<dyn ScreenRoom>) -> Option<Self> {
        let (cols, rows) = sane_terminal_size(cols, rows);
        let (row_room, most_rows) = (usize::from(cols), usize::from(rows));
        room.resize(cost(most_rows, row_room, most_rows))
            .then(|| Self::of_size(cols, rows, room))
    }

    fn of_size(cols: u16, rows: u16, room: Box<dyn ScreenRoom>) -> Self {
        Self {
            parser: BoundedParser::new(cols, rows),
            row_room: usize::from(cols),
            most_rows: usize::from(rows),
            room,
            allowance: Allowance::new(),
            unyielded: 0,
        }
    }

    /// What `read` finds on the screen.
    pub fn read<T>(&self, read: impl FnOnce(&vt100::Screen) -> T) -> Result<T, ScreenLoss> {
        caught(|| read(self.parser.screen()))
    }

    /// Writes `data` to the screen, giving other tasks their turn in between. After
    /// an error the rest of it was dropped.
    pub async fn feed(&mut self, data: &[u8]) -> Result<(), ScreenLoss> {
        let mut rest = data;
        while !rest.is_empty() {
            let (taken, work) = self.feed_slice(rest)?;
            rest = rest.get(taken..).unwrap_or_default();
            self.spend(work, taken)?;
            if self.unyielded >= SLICE_WORK {
                self.unyielded = 0;
                tokio::task::yield_now().await;
            }
        }
        Ok(())
    }

    fn spend(&mut self, work: u64, bytes: usize) -> Result<(), ScreenLoss> {
        self.unyielded = self.unyielded.saturating_add(work);
        if self.allowance.spend(work, bytes) {
            Ok(())
        } else {
            Err(ScreenLoss::TooMuchWork)
        }
    }

    /// As [`BoundedParser::process`], for as much as there is to do before other
    /// tasks have their turn.
    fn feed_slice(&mut self, data: &[u8]) -> Result<(usize, u64), ScreenLoss> {
        let most = SLICE_WORK.saturating_sub(self.unyielded);
        let rows = usize::from(self.read(vt100::Screen::size)?.0);
        let (most_rows, row_room, counted) = (self.most_rows, &mut self.row_room, &mut self.room);
        let make_room = |cells| {
            let room = grown(*row_room, cells);
            let fits = room == *row_room || counted.resize(cost(rows, room, most_rows));
            if fits {
                *row_room = room;
            }
            fits
        };
        caught(|| self.parser.process(data, most, make_room))?.ok_or(ScreenLoss::NoRoom)
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), ScreenLoss> {
        let (cols, rows) = sane_terminal_size(cols, rows);
        if self.read(vt100::Screen::size)? == (rows, cols) {
            return Ok(());
        }
        let row_room = grown(self.row_room, usize::from(cols));
        let most_rows = self.most_rows.max(usize::from(rows));
        // The main screen and the alternate one.
        self.spend(2 * u64::from(rows) * u64::from(cols), 0)?;
        let fits = self
            .room
            .resize(cost(usize::from(rows), row_room, most_rows));
        if !fits {
            return Err(ScreenLoss::NoRoom);
        }
        (self.row_room, self.most_rows) = (row_room, most_rows);
        caught(|| self.parser.set_size(cols, rows))
    }

    pub fn snapshot(&self) -> Result<Vec<u8>, ScreenLoss> {
        self.read(|screen| {
            let mut out = Vec::new();
            if screen.alternate_screen() {
                // state_formatted() output does not include this alt mode switch
                out.extend_from_slice(b"\x1b[?1049h");
            }
            out.extend_from_slice(&screen.state_formatted());
            out
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn feed(screen: &mut TerminalScreen, data: &[u8]) -> Result<(), ScreenLoss> {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(screen.feed(data))
    }

    fn restored(snapshot: &[u8], cols: u16, rows: u16) -> TerminalScreen {
        let mut restored = TerminalScreen::new(cols, rows);
        feed(&mut restored, snapshot).unwrap();
        restored
    }

    fn contents(screen: &TerminalScreen) -> String {
        screen.read(vt100::Screen::contents).unwrap()
    }

    #[test]
    fn snapshot_reproduces_the_screen() {
        let mut screen = TerminalScreen::new(80, 24);
        feed(&mut screen, b"hello\r\n\x1b[31mworld\x1b[0m\r\nthird line").unwrap();
        let restored = restored(&screen.snapshot().unwrap(), 80, 24);
        assert_eq!(contents(&restored), contents(&screen));
        assert!(contents(&restored).contains("world"));
    }

    #[test]
    fn snapshot_reproduces_the_screen_after_a_resize() {
        let mut screen = TerminalScreen::new(80, 24);
        feed(&mut screen, b"before resize\r\n").unwrap();
        screen.resize(100, 40).unwrap();
        feed(&mut screen, b"after resize").unwrap();
        let restored = restored(&screen.snapshot().unwrap(), 100, 40);
        assert_eq!(contents(&restored), contents(&screen));
    }

    #[test]
    fn alternate_screen_snapshot_restores_into_alternate_mode() {
        let mut screen = TerminalScreen::new(80, 24);
        feed(&mut screen, b"shell output\r\n").unwrap();
        feed(&mut screen, b"\x1b[?1049hfullscreen app").unwrap();
        let restored = restored(&screen.snapshot().unwrap(), 80, 24);
        assert!(restored.read(vt100::Screen::alternate_screen).unwrap());
        assert_eq!(contents(&restored), contents(&screen));
        assert!(contents(&restored).contains("fullscreen app"));
    }

    #[test]
    fn degenerate_size_does_not_panic() {
        let mut screen = TerminalScreen::new(0, 0);
        feed(&mut screen, b"still fine").unwrap();
        screen.resize(0, 0).unwrap();
        assert!(!screen.snapshot().unwrap().is_empty());
    }

    /// Counts up to `limit` bytes, for the test to see too.
    struct Limited {
        limit: usize,
        counted: Arc<AtomicUsize>,
    }

    impl ScreenRoom for Limited {
        fn resize(&mut self, bytes: usize) -> bool {
            let fits = bytes <= self.limit;
            if fits {
                self.counted.store(bytes, Ordering::SeqCst);
            }
            fits
        }
    }

    fn limited(limit: usize) -> (Box<Limited>, impl Fn() -> usize) {
        let counted = Arc::new(AtomicUsize::new(0));
        let room = Limited {
            limit,
            counted: counted.clone(),
        };
        (Box::new(room), move || counted.load(Ordering::SeqCst))
    }

    /// Rows that had to grow keep twice their room, and that counts.
    #[test]
    fn the_room_of_grown_rows_counts() {
        let (room, taken) = limited(usize::MAX);
        let mut screen = TerminalScreen::counted(80, 24, room).unwrap();
        assert_eq!(taken(), cost(24, 80, 24));
        feed(&mut screen, b"text\r\x1b[31mred\x1b]0;title\x07").unwrap();
        assert_eq!(taken(), cost(24, 80, 24));
        feed(&mut screen, b"\r\x1b[60000@").unwrap();
        assert_eq!(taken(), cost(24, 160, 24));
        screen.resize(200, 50).unwrap();
        assert_eq!(taken(), cost(50, 320, 50));
        screen.resize(80, 24).unwrap();
        assert_eq!(taken(), cost(24, 320, 50));
        screen.resize(u16::MAX, u16::MAX).unwrap();
        assert_eq!(screen.read(vt100::Screen::size), Ok((256, 1024)));
        assert_eq!(taken(), cost(256, 1024, 256));
    }

    /// Without room nothing grows, and what is held stays counted.
    #[test]
    fn nothing_grows_without_room() {
        let all = cost(24, 80, 24);
        assert!(TerminalScreen::counted(80, 24, limited(all - 1).0).is_none());
        let (room, taken) = limited(all);
        let mut screen = TerminalScreen::counted(80, 24, room).unwrap();
        assert_eq!(screen.resize(81, 24), Err(ScreenLoss::NoRoom));
        assert_eq!(screen.read(vt100::Screen::size), Ok((24, 80)));
        feed(&mut screen, b"text").unwrap();
        assert_eq!(feed(&mut screen, b"\r\x1b[@text"), Err(ScreenLoss::NoRoom));
        assert_eq!(taken(), all);
    }

    /// Whatever the output, and wherever it is cut, the screen shows what the
    /// emulator alone would show.
    #[test]
    fn it_shows_what_the_emulator_shows() {
        const OUTPUTS: &[&str] = &[
            "plain text\r\nand more of it, long enough to wrap",
            "abcdef\r\x1b[3@XY\x1b[@Z",
            "abcdef\r\x1b[2C\x1b[500@X",
            "abcdef\r\x1b[2C\x1b[65535@X\x1b[99999999;7@Y",
            "one\r\ntwo\r\nthree\x1b[1;1H\x1b[2Lx\x1b[4000Ly\x1b[3T\x1b[9999Tz",
            "a\x1b[2:9@b\x1b[;5@c\x1b[?700@d\x1b[7 @e\x1b[5>@f\x1b[0@g",
            "title \x1b]0;a [31m title @\x07after\x1b]2;x\x1b\\it\x1b]52;c;YQ==\x18.\x1b]\x1a!",
            "\x1bP1$r[3@\x1b\\dcs \x1b_apc ] [5@\x1b\\\x1bX]9@\x18sos",
            "\x1b[3\x1b[1@x\x1b\x1b[2@y\x1b[4\x18@z\x1b[4\r@w\x1b(]0;m",
            "\u{e9}\u{4e2d}\u{6587}\r\x1b[1C\x1b[300@\u{4e2d}\x1b7\x1bc\x1b8new",
            "\x1b[?1049h\x1b[3;3Halt\x1b[2@\x1b[77L\x1b[?1049lmain",
        ];
        for output in OUTPUTS {
            let mut alone = vt100::Parser::new(6, 20, 0);
            alone.process(output.as_bytes());
            for (cut, most) in (1..=output.len()).flat_map(|cut| [(cut, u64::MAX), (cut, 200)]) {
                let mut screen = BoundedParser::new(20, 6);
                for mut piece in output.as_bytes().chunks(cut) {
                    while !piece.is_empty() {
                        let (taken, _) = screen.process(piece, most, |_| true).unwrap();
                        piece = &piece[taken..];
                    }
                }
                assert_eq!(
                    screen.screen().state_formatted(),
                    alone.screen().state_formatted(),
                    "{output:?} in pieces of {cut} and slices of {most}"
                );
            }
        }
    }

    /// What the emulator gets of `pieces`, on a screen of 24 rows by 80.
    fn written<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
        let (mut sequence, mut written) = (Sequence::default(), Vec::new());
        for piece in pieces {
            let write = |bytes: &[u8]| written.extend_from_slice(bytes);
            let taken = sequence.filter((24, 80), piece, u64::MAX, |_| true, write);
            assert_eq!(taken.map(|(bytes, _)| bytes), Some(piece.len()));
        }
        written
    }

    /// The emulator gets nothing it would collect, however it is cut.
    #[test]
    fn system_commands_are_not_collected() {
        let title = [b'a'; 1000];
        let pieces = [&b"a\x1b"[..], b"]", b"0;"].into_iter();
        let pieces = pieces.chain(std::iter::repeat_n(&title[..], 1000));
        assert_eq!(written(pieces.chain([&b"\x07b"[..]])), b"a\x1b]\x07b");
    }

    /// Nor does it insert more than the screen has.
    #[test]
    fn inserts_are_no_larger_than_the_screen() {
        for (kind, most) in [('@', 80), ('L', 24), ('T', 24)] {
            let sequence = format!("\x1b[65535{kind}x");
            let expected = format!("\x1b[65535\x18\x1b[{most}{kind}x");
            for cut in 1..=sequence.len() {
                assert_eq!(
                    written(sequence.as_bytes().chunks(cut)),
                    expected.as_bytes(),
                    "in pieces of {cut}"
                );
            }
            let sequence = format!("\x1b[{most}{kind}");
            assert_eq!(written([sequence.as_bytes()]), sequence.as_bytes());
        }
    }

    /// The work of `output`, however it is cut, on a screen of so many rows and
    /// columns.
    fn work(output: &[u8], size: (u16, u16)) -> u64 {
        let of = |cut| {
            let mut sequence = Sequence::default();
            let works = output.chunks(cut).map(|piece| {
                let done = sequence.filter(size, piece, u64::MAX, |_| true, |_| ());
                done.unwrap().1
            });
            works.sum::<u64>()
        };
        assert_eq!(of(1), of(output.len()), "{output:?}");
        of(1)
    }

    /// Nothing the emulator does cell by cell is taken for less than it is.
    #[test]
    fn expensive_sequences_count_for_the_cells_they_touch() {
        const LINE: u64 = 1024;
        const SCREEN: u64 = 256 * LINE;
        for (sequence, cells) in [
            ("\x1b[2J", SCREEN),
            ("\x1b[J", SCREEN),
            ("\x1b[?2J", SCREEN),
            ("\x1bc", SCREEN),
            ("\x1b[?1049h", SCREEN),
            ("\x1b[?25;1049;47;1049h", 3 * SCREEN),
            ("\x1b[1024@", LINE * LINE),
            ("\x1b[65535@", LINE * LINE),
            ("\x1b[1024P", LINE * LINE / 2),
            ("\x1b[256L", SCREEN),
            ("\x1b[256M", SCREEN),
            ("\x1b[256S", SCREEN),
            ("\x1b[65535;1T", SCREEN),
            ("\x1b[1024X", LINE),
            ("\x1b[K", LINE),
            ("\x1b[3\nm", LINE),
            ("\n", LINE),
            ("\x1bM", LINE),
            // Then the next character scrolls.
            ("\x1b8", LINE),
            ("\x1b[1024G", LINE),
        ] {
            let work = work(sequence.as_bytes(), (256, 1024));
            assert!(work >= cells, "{sequence:?} counts for {work}");
        }
    }

    /// A program can go on with these for as long as it likes.
    #[test]
    fn ordinary_output_earns_what_it_costs() {
        let line = "a line of a file, or of the output of a build ".repeat(4);
        let lines = format!("{line}\r\n");
        let redraw: String = (1..=67)
            .map(|row| format!("\x1b[{row};1H\x1b[38;5;{row}m{line}\x1b[K"))
            .collect();
        for output in [
            "1234\r\n",
            &lines,
            &format!("\x1b[?25l{redraw}\x1b[?25h"),
            &format!("\x1b[H\x1b[2J{}", lines.repeat(66)),
            &format!("\x1b[1;66r\x1b[66;1H\n\x1b[1;67r\x1b[66;1H{line}\x1b[K"),
            &format!("\x1b[1;1H\x1b[L{line}\x1b[67;200H12:00"),
        ] {
            let work = work(output.as_bytes(), (67, 240));
            let earned = output.len() as u64 * WORK_PER_BYTE;
            assert!(work <= earned, "{output:?} costs {work} of {earned}");
        }
    }

    #[test]
    fn the_allowance_comes_back() {
        let mut allowance = Allowance::new();
        assert!(allowance.spend(MOST_WORK, 0));
        assert!(!allowance.spend(MOST_WORK, 0));
        allowance.refilled -= std::time::Duration::from_secs(40);
        assert!(allowance.spend(MOST_WORK, 0));
    }

    /// Output that is all work ends the screen, and other tasks run meanwhile.
    #[tokio::test]
    async fn expensive_output_ends_the_screen_and_holds_up_no_one() {
        let turns = Arc::new(AtomicUsize::new(0));
        let other = tokio::spawn({
            let turns = turns.clone();
            async move {
                loop {
                    turns.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                }
            }
        });
        let mut screen = TerminalScreen::new(1024, 256);
        let output = b"\x1b[2J".repeat(8192);
        assert_eq!(screen.feed(&output).await, Err(ScreenLoss::TooMuchWork));
        other.abort();
        // One for each screen cleared.
        let turns = turns.load(Ordering::SeqCst) as u64;
        assert!(turns >= MOST_WORK / SLICE_WORK / 2, "{turns} turns");
    }

    /// Full redraws one after the other, each of a cleared screen.
    #[tokio::test]
    async fn heavy_redraws_keep_the_screen() {
        let mut screen = TerminalScreen::new(240, 67);
        for frame in 0..300 {
            let mut output = String::from("\x1b[?25l\x1b[H\x1b[2J");
            for row in 1..=67 {
                output += &format!("\x1b[{row};1H\x1b[7mframe {frame}\x1b[0m\x1b[K");
            }
            output += "\x1b[?25h";
            assert_eq!(screen.feed(output.as_bytes()).await, Ok(()));
        }
        assert!(contents(&screen).contains("frame 299"));
    }

    /// Shows `output` once a smaller size has cut the wide character in the last
    /// column: the emulator alone panics with `message`, a screen only fails.
    fn fails_at_a_cut_wide_character(output: &[u8], message: &str) {
        let wide = "\x1b[79G\u{4e2d}".as_bytes();
        let mut alone = vt100::Parser::new(24, 80, 0);
        alone.process(wide);
        alone.screen_mut().set_size(24, 79);
        let panic = catch_unwind(AssertUnwindSafe(|| alone.process(output))).unwrap_err();
        let said = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied());
        assert!(said.is_some_and(|said| said.contains(message)), "{said:?}");

        let mut screen = TerminalScreen::new(80, 24);
        feed(&mut screen, wide).unwrap();
        screen.resize(79, 24).unwrap();
        assert_eq!(feed(&mut screen, output), Err(ScreenLoss::Failed));
    }

    /// `Screen::text`, which looks for the other half.
    #[test]
    fn writing_over_a_cut_wide_character_is_caught() {
        fails_at_a_cut_wide_character(b"\x1b[79Gx", "`None` value");
    }

    /// `Row::clear_wide`, which clears it.
    #[test]
    fn erasing_a_cut_wide_character_is_caught() {
        fails_at_a_cut_wide_character(b"\x1b[79G\x1b[K", "index out of bounds");
    }
}
