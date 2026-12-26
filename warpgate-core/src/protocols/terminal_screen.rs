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

/// Where the output is in an escape sequence, as far as it matters here. Other
/// strings than an operating system command, and other sequences than a control
/// sequence, are like text: they too only end before the next escape.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Sequence {
    #[default]
    Text,
    Escape,
    /// `ESC [`: `count` is its first parameter, still being read if `first`.
    /// `plain` until it turns out to be one of the private sequences.
    Control {
        count: u16,
        first: bool,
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
                plain: true,
            },
            (Self::Escape, b']') => Self::SystemCommand,
            (Self::Escape, 0x20..=0x7e)
            | (Self::Control { .. }, 0x40..=0x7e)
            | (Self::SystemCommand, 0x07) => Self::Text,
            (
                Self::Control {
                    count,
                    first: true,
                    plain,
                },
                b'0'..=b'9',
            ) => Self::Control {
                count: count
                    .saturating_mul(10)
                    .saturating_add((byte - b'0') as u16),
                first: true,
                plain,
            },
            (Self::Control { count, plain, .. }, b':' | b';') => Self::Control {
                count,
                first: false,
                plain,
            },
            (Self::Control { count, first, .. }, 0x20..=0x2f | 0x3c..=0x3f) => Self::Control {
                count,
                first,
                plain: false,
            },
            (same, _) => same,
        }
    }

    /// Passes `data` on to `write` for a screen of `(rows, cols)`, without
    /// operating system commands, and with at most as many cells or lines
    /// inserted as the screen has, which does the same as more.
    fn filter(
        &mut self,
        (rows, cols): (u16, u16),
        data: &[u8],
        mut make_room: impl FnMut(usize) -> bool,
        mut write: impl FnMut(&[u8]),
    ) -> bool {
        // Where what was not yet written begins.
        let mut start = 0;
        for (at, &byte) in data.iter().enumerate() {
            let before = *self;
            *self = before.next(byte);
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
                        return false;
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
        }
        write(data.get(start..).unwrap_or_default());
        true
    }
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

    /// Writes `data` to the screen. Before cells are inserted into a row
    /// `make_room` gets how many it will hold for a moment, at most twice the
    /// screen's width. If it returns `false`, the rest of `data` is dropped, and
    /// so does this.
    fn process(&mut self, data: &[u8], make_room: impl FnMut(usize) -> bool) -> bool {
        let size = self.parser.screen().size();
        self.sequence
            .filter(size, data, make_room, |bytes| self.parser.process(bytes))
    }
}

/// Headless VT that can make snapshots. The target chooses what is written to
/// it and the client its size, so it holds no more than is counted for it: its
/// cells, whose room grows in known steps ([`BoundedParser`]).
pub struct TerminalScreen {
    parser: BoundedParser,
    /// The cells the longest row has room for: rows keep the room they had.
    row_room: usize,
    /// The most rows there were.
    most_rows: usize,
    room: Box<dyn ScreenRoom>,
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
        }
    }

    pub fn screen(&self) -> &vt100::Screen {
        self.parser.screen()
    }

    /// Writes `data` to the screen: `false` when there is no room for what it
    /// does, and the rest of it was dropped.
    #[must_use]
    pub fn feed(&mut self, data: &[u8]) -> bool {
        let rows = usize::from(self.screen().size().0);
        let (most_rows, row_room, counted) = (self.most_rows, &mut self.row_room, &mut self.room);
        self.parser.process(data, |cells| {
            let room = grown(*row_room, cells);
            let fits = room == *row_room || counted.resize(cost(rows, room, most_rows));
            if fits {
                *row_room = room;
            }
            fits
        })
    }

    /// `false`, with the size unchanged, when there is no room for it.
    #[must_use]
    pub fn resize(&mut self, cols: u16, rows: u16) -> bool {
        let (cols, rows) = sane_terminal_size(cols, rows);
        let row_room = grown(self.row_room, usize::from(cols));
        let most_rows = self.most_rows.max(usize::from(rows));
        let fits = self
            .room
            .resize(cost(usize::from(rows), row_room, most_rows));
        if fits {
            (self.row_room, self.most_rows) = (row_room, most_rows);
            self.parser.set_size(cols, rows);
        }
        fits
    }

    pub fn snapshot(&self) -> Vec<u8> {
        let screen = self.parser.screen();
        let mut out = Vec::new();
        if screen.alternate_screen() {
            // state_formatted() output does not include this alt mode switch
            out.extend_from_slice(b"\x1b[?1049h");
        }
        out.extend_from_slice(&screen.state_formatted());
        out
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn restored(snapshot: &[u8], cols: u16, rows: u16) -> TerminalScreen {
        let mut restored = TerminalScreen::new(cols, rows);
        assert!(restored.feed(snapshot));
        restored
    }

    fn contents(screen: &TerminalScreen) -> String {
        screen.screen().contents()
    }

    #[test]
    fn snapshot_reproduces_the_screen() {
        let mut screen = TerminalScreen::new(80, 24);
        assert!(screen.feed(b"hello\r\n\x1b[31mworld\x1b[0m\r\nthird line"));
        let restored = restored(&screen.snapshot(), 80, 24);
        assert_eq!(contents(&restored), contents(&screen));
        assert!(contents(&restored).contains("world"));
    }

    #[test]
    fn snapshot_reproduces_the_screen_after_a_resize() {
        let mut screen = TerminalScreen::new(80, 24);
        assert!(screen.feed(b"before resize\r\n"));
        assert!(screen.resize(100, 40));
        assert!(screen.feed(b"after resize"));
        let restored = restored(&screen.snapshot(), 100, 40);
        assert_eq!(contents(&restored), contents(&screen));
    }

    #[test]
    fn alternate_screen_snapshot_restores_into_alternate_mode() {
        let mut screen = TerminalScreen::new(80, 24);
        assert!(screen.feed(b"shell output\r\n"));
        assert!(screen.feed(b"\x1b[?1049hfullscreen app"));
        let restored = restored(&screen.snapshot(), 80, 24);
        assert!(restored.screen().alternate_screen());
        assert_eq!(contents(&restored), contents(&screen));
        assert!(contents(&restored).contains("fullscreen app"));
    }

    #[test]
    fn degenerate_size_does_not_panic() {
        let mut screen = TerminalScreen::new(0, 0);
        assert!(screen.feed(b"still fine"));
        assert!(screen.resize(0, 0));
        assert!(!screen.snapshot().is_empty());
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
        assert!(screen.feed(b"text\r\x1b[31mred\x1b]0;title\x07"));
        assert_eq!(taken(), cost(24, 80, 24));
        assert!(screen.feed(b"\r\x1b[60000@"));
        assert_eq!(taken(), cost(24, 160, 24));
        assert!(screen.resize(200, 50));
        assert_eq!(taken(), cost(50, 320, 50));
        assert!(screen.resize(80, 24));
        assert_eq!(taken(), cost(24, 320, 50));
        assert!(screen.resize(u16::MAX, u16::MAX));
        assert_eq!(screen.screen().size(), (256, 1024));
        assert_eq!(taken(), cost(256, 1024, 256));
    }

    /// Without room nothing grows, and what is held stays counted.
    #[test]
    fn nothing_grows_without_room() {
        let all = cost(24, 80, 24);
        assert!(TerminalScreen::counted(80, 24, limited(all - 1).0).is_none());
        let (room, taken) = limited(all);
        let mut screen = TerminalScreen::counted(80, 24, room).unwrap();
        assert!(!screen.resize(81, 24));
        assert_eq!(screen.screen().size(), (24, 80));
        assert!(screen.feed(b"text"));
        assert!(!screen.feed(b"\r\x1b[@text"));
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
            for cut in 1..=output.len() {
                let mut screen = BoundedParser::new(20, 6);
                for piece in output.as_bytes().chunks(cut) {
                    assert!(screen.process(piece, |_| true));
                }
                assert_eq!(
                    screen.screen().state_formatted(),
                    alone.screen().state_formatted(),
                    "{output:?} in pieces of {cut}"
                );
            }
        }
    }

    /// What the emulator gets of `pieces`, on a screen of 24 rows by 80.
    fn written<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
        let (mut sequence, mut written) = (Sequence::default(), Vec::new());
        for piece in pieces {
            let write = |bytes: &[u8]| written.extend_from_slice(bytes);
            assert!(sequence.filter((24, 80), piece, |_| true, write));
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
}
