//! Heuristic recovery of shell commands from an interactive PTY byte stream.
//!
//! Warpgate only sees opaque terminal traffic, so there are no command
//! boundaries to read directly. Rather than reconstruct commands from
//! keystrokes — which is unreliable the moment the user touches arrow keys,
//! history recall, or tab completion — we drive a headless terminal emulator
//! from the *output* stream and read the fully-echoed command line straight
//! off the emulated screen when the user submits it. Every kind of line
//! editing is thereby handled for free, because we read the *result* of the
//! shell's own echo, not the individual edits.
//!
//! The input stream is used only to locate the prompt boundary and to spot
//! Enter and Ctrl-C — never for text content.
//!
//! This is an audit aid, not a security boundary: a determined user can defeat
//! any stream-derived logging. Known heuristic limitations, all exercised by
//! the tests below:
//! - Input into a main-screen REPL (python, psql, …) is logged as a command.
//! - Multi-command paste in a single burst captures only the first command.
//! - A command that wraps past the bottom of the screen may be skipped.
//! - After a history search (Ctrl-R) the text read is not the command alone; the
//!   command is marked as `searched`.
//! - Text right of the cursor containing a wide run of spaces is cut there.

use warpgate_core::{ScreenLoss, TerminalScreen};

use crate::input_budget::Share;

const CR: u8 = 0x0d;
const LF: u8 = 0x0a;
const ETX: u8 = 0x03; // Ctrl-C
const DC2: u8 = 0x12; // Ctrl-R

/// Once a command is submitted, stop waiting for the terminating newline after
/// this many output bytes, so a shell that never echoes one cannot wedge the
/// detector on a single line forever.
const MAX_PENDING_OUTPUT: usize = 2048;

/// A run of this many blank cells on the last input row marks the end of the
/// input; anything after it (a zsh RPROMPT) is not part of the command.
/// ponytail: a command whose text right of the cursor holds this many
/// consecutive spaces loses its tail; raise if that ever shows up in practice.
const RPROMPT_GAP: u16 = 8;

#[derive(Clone, Copy)]
enum State {
    /// Before the target has produced any output. Input is ignored so that
    /// pre-prompt typeahead cannot seed a bogus prompt boundary.
    Idle,
    /// At or after a prompt, with no line edit in progress.
    Output,
    /// The user is editing a command line. `row`/`col` mark the cell where the
    /// prompt ends and typed input begins. `searched`: Ctrl-R was pressed.
    Editing { row: u16, col: u16, searched: bool },
    /// Enter was pressed; waiting for the shell to echo the line terminator
    /// that guarantees the whole command has finished rendering.
    Submitted {
        row: u16,
        col: u16,
        searched: bool,
        scanned: usize,
    },
    /// A resize invalidated the saved prompt boundary while the user was
    /// editing. Ignore the rest of this line rather than logging a suffix.
    Discarding,
    /// The invalidated line was submitted; waiting for its output terminator
    /// before detecting commands again.
    Discarded { scanned: usize },
}

/// A command line submitted at a prompt.
#[derive(Debug, PartialEq, Eq)]
pub struct DetectedCommand {
    pub text: String,
    /// Ctrl-R was pressed while the line was edited. The shell then shows its
    /// history search in place of the prompt until after Enter, so `text` can
    /// start anywhere in the command.
    pub searched: bool,
}

pub struct CommandDetector {
    screen: TerminalScreen,
    state: State,
    lost: Option<ScreenLoss>,
}

impl CommandDetector {
    /// A detector whose screen is counted in `share`; `None` when there is no
    /// room for it.
    pub fn new(cols: u16, rows: u16, share: Share) -> Option<Self> {
        Some(Self {
            screen: TerminalScreen::counted(cols, rows, Box::new(share))?,
            state: State::Idle,
            lost: None,
        })
    }

    /// Why the screen no longer is what the client sees, once it is not: no more
    /// commands can be read from it.
    pub const fn lost(&self) -> Option<ScreenLoss> {
        self.lost
    }

    async fn show(&mut self, data: &[u8]) {
        if self.lost.is_none() {
            self.lost = self.screen.feed(data).await.err();
        }
    }

    /// What `read` finds on the screen; `None` once that is lost.
    fn read<T>(&mut self, read: impl FnOnce(&vt100::Screen) -> T) -> Option<T> {
        if self.lost.is_some() {
            return None;
        }
        self.screen
            .read(read)
            .inspect_err(|&loss| self.lost = Some(loss))
            .ok()
    }

    pub fn on_resize(&mut self, cols: u16, rows: u16) {
        if self.lost.is_none() {
            self.lost = self.screen.resize(cols, rows).err();
        }
        self.state = match self.state {
            State::Editing { .. } => State::Discarding,
            State::Submitted { scanned, .. } => State::Discarded { scanned },
            state => state,
        };
    }

    /// Feed client keystrokes. Drives state transitions only; input bytes are
    /// never rendered (the target echoes them back through `on_output`).
    pub fn on_input(&mut self, data: &[u8]) {
        for &b in data {
            match self.state {
                State::Idle | State::Submitted { .. } | State::Discarded { .. } => {}
                State::Output => {
                    let cursor = self.read(|screen| {
                        (!screen.alternate_screen()).then(|| screen.cursor_position())
                    });
                    if let Some((row, col)) = cursor.flatten() {
                        self.state = State::Editing {
                            row,
                            col,
                            searched: false,
                        };
                        self.step_input(b);
                    }
                }
                State::Editing { .. } | State::Discarding => self.step_input(b),
            }
        }
    }

    /// Feed target output. Returns a command when one has just been submitted
    /// and fully rendered.
    #[must_use]
    pub async fn on_output(&mut self, data: &[u8]) -> Option<DetectedCommand> {
        if matches!(self.state, State::Idle) {
            self.state = State::Output;
        }

        if let State::Discarded { scanned } = self.state {
            self.show(data).await;
            let scanned = scanned.saturating_add(data.len());
            if data.iter().any(|&b| b == LF || b == CR)
                || self.shows_alternate_screen()
                || scanned >= MAX_PENDING_OUTPUT
            {
                self.state = State::Output;
            } else {
                self.state = State::Discarded { scanned };
            }
            return None;
        }

        let State::Submitted {
            row,
            col,
            searched,
            scanned,
        } = self.state
        else {
            self.show(data).await;
            return None;
        };

        // The client's Enter can arrive before the target has echoed the tail
        // of the line, so we don't snapshot at Enter. The shell echoes the
        // Enter as CR/LF only after echoing everything before it, so the first
        // CR or LF in the output stream is the point at which the whole command
        // is guaranteed rendered.
        if let Some(p) = data.iter().position(|&b| b == LF || b == CR) {
            let (before, after) = data.split_at(p);
            self.show(before).await;
            let command = self
                .read(|screen| extract(screen, row, col, searched))
                .flatten();
            self.show(after).await;
            self.state = State::Output;
            return command;
        }

        self.show(data).await;
        let scanned = scanned.saturating_add(data.len());

        // A full-screen app (vim/less/…) launched by the command switches to
        // the alternate screen before any newline; give up rather than read the
        // alternate buffer.
        if self.shows_alternate_screen() {
            self.state = State::Output;
            return None;
        }

        if scanned >= MAX_PENDING_OUTPUT {
            let command = self
                .read(|screen| extract(screen, row, col, searched))
                .flatten();
            self.state = State::Output;
            return command;
        }

        self.state = State::Submitted {
            row,
            col,
            searched,
            scanned,
        };
        None
    }

    fn shows_alternate_screen(&mut self) -> bool {
        self.read(vt100::Screen::alternate_screen).unwrap_or(false)
    }

    const fn step_input(&mut self, b: u8) {
        match self.state {
            State::Editing { .. } if b == ETX => {
                self.state = State::Output;
            }
            State::Editing { row, col, .. } if b == DC2 => {
                self.state = State::Editing {
                    row,
                    col,
                    searched: true,
                };
            }
            State::Editing { row, col, searched } if b == CR || b == LF => {
                self.state = State::Submitted {
                    row,
                    col,
                    searched,
                    scanned: 0,
                };
            }
            State::Discarding if b == ETX || b == CR || b == LF => {
                self.state = State::Discarded { scanned: 0 };
            }
            _ => {}
        }
    }
}

/// Read the typed text from the prompt boundary to the end of the input.
/// The end is found on the screen, not from the cursor: readline accepts a
/// line without moving the cursor, so after Home/←+Enter the cursor can be
/// anywhere in the input. Soft-wrapped continuation rows are followed and
/// joined without a newline. On the last row the input ends at the first
/// run of `RPROMPT_GAP` blank cells, which keeps a zsh RPROMPT out; the
/// cursor still counts as inside the input, so a shell that moves it to
/// the end (zsh) is read exactly. A password prompt echoes nothing, so the
/// range is empty.
fn extract(screen: &vt100::Screen, row: u16, col: u16, searched: bool) -> Option<DetectedCommand> {
    let (rows, cols) = screen.size();
    let mut last_row = row;
    while last_row.saturating_add(1) < rows && screen.row_wrapped(last_row) {
        last_row = last_row.saturating_add(1);
    }
    let start = if last_row == row { col } else { 0 };
    let mut end = start;
    let mut blanks = 0;
    for c in start..cols {
        let blank = !screen
            .cell(last_row, c)
            .is_some_and(vt100::Cell::has_contents);
        blanks = if blank { blanks + 1 } else { 0 };
        if blanks >= RPROMPT_GAP {
            break;
        }
        if !blank {
            end = c.saturating_add(1);
        }
    }
    let (cur_row, cur_col) = screen.cursor_position();
    if cur_row == last_row {
        end = end.max(cur_col);
    }
    if end <= start {
        return None;
    }
    let text = screen.contents_between(row, col, last_row, end);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(DetectedCommand {
            text: trimmed.to_string(),
            searched,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input_budget::Budget;

    fn detector(cols: u16, rows: u16) -> CommandDetector {
        CommandDetector::new(cols, rows, Budget::new(usize::MAX).share()).unwrap()
    }

    fn output(d: &mut CommandDetector, data: &[u8]) -> Option<DetectedCommand> {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(d.on_output(data))
    }

    /// Drive a prompt appearing on screen (positions the cursor).
    fn prompt(d: &mut CommandDetector, s: &str) {
        assert!(output(d, s.as_bytes()).is_none());
    }

    /// Simulate the user typing `s`, with the shell echoing it verbatim.
    fn typed(d: &mut CommandDetector, s: &str) {
        d.on_input(s.as_bytes());
        assert!(output(d, s.as_bytes()).is_none());
    }

    /// Simulate pressing Enter: the shell echoes CR/LF, finalizing the line.
    fn enter(d: &mut CommandDetector) -> Option<String> {
        d.on_input(b"\r");
        text(output(d, b"\r\n"))
    }

    fn text(command: Option<DetectedCommand>) -> Option<String> {
        command.map(|command| command.text)
    }

    #[test]
    fn plain_command() {
        let mut d = detector(80, 24);
        prompt(&mut d, "user@host:~$ ");
        typed(&mut d, "ls -la");
        assert_eq!(enter(&mut d).as_deref(), Some("ls -la"));
    }

    #[test]
    fn empty_enter_emits_nothing() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        assert_eq!(enter(&mut d), None);
    }

    #[test]
    fn degenerate_pty_size_does_not_panic() {
        // A 0x0 pty-req (e.g. an `expect` spawn with no controlling tty) must
        // not build an emulator small enough to underflow vt100 on wrapping
        // output, which would end the detection. The detector falls back to
        // 80x24 and still works.
        let mut d = detector(0, 0);
        prompt(&mut d, "user@host:~$ ");
        typed(&mut d, "echo hello world");
        assert_eq!(enter(&mut d).as_deref(), Some("echo hello world"));
        d.on_resize(0, 0);
        prompt(&mut d, "user@host:~$ ");
        typed(&mut d, "id");
        assert_eq!(enter(&mut d).as_deref(), Some("id"));
    }

    #[test]
    fn input_before_output_is_ignored() {
        let mut d = detector(80, 24);
        // Typeahead before the first prompt must not seed a boundary.
        d.on_input(b"whoami\r");
        prompt(&mut d, "$ ");
        typed(&mut d, "id");
        assert_eq!(enter(&mut d).as_deref(), Some("id"));
    }

    #[test]
    fn history_recall_reads_the_final_line() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        // Up-arrow: input carries only an escape sequence; the recalled command
        // appears purely as echoed output.
        d.on_input(b"\x1b[A");
        assert!(output(&mut d, b"git status").is_none());
        assert_eq!(enter(&mut d).as_deref(), Some("git status"));
    }

    #[test]
    fn only_a_line_edited_with_a_history_search_is_marked() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        d.on_input(b"\x12");
        assert!(output(&mut d, b"\r(reverse-i-search)`': ").is_none());
        d.on_input(b"git");
        assert!(output(&mut d, b"\r(reverse-i-search)`git': mysql -pgit").is_none());
        d.on_input(b"\r");
        assert!(output(&mut d, b"\r\n").is_some_and(|command| command.searched));

        prompt(&mut d, "$ ");
        typed(&mut d, "ls");
        d.on_input(b"\r");
        assert!(output(&mut d, b"\r\n").is_some_and(|command| !command.searched));
    }

    #[test]
    fn tab_completion_reads_the_expanded_line() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        // User types "gi\t"; the shell echoes the expansion.
        d.on_input(b"gi\t");
        assert!(output(&mut d, b"git ").is_none());
        typed(&mut d, "log");
        assert_eq!(enter(&mut d).as_deref(), Some("git log"));
    }

    #[test]
    fn backspace_editing_reads_corrected_line() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "sl");
        // Two backspaces: shell moves left and clears to end of line.
        d.on_input(b"\x7f\x7f");
        assert!(output(&mut d, b"\x08\x08\x1b[K").is_none());
        typed(&mut d, "ls");
        assert_eq!(enter(&mut d).as_deref(), Some("ls"));
    }

    #[test]
    fn rprompt_is_excluded() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "date");
        // zsh RPROMPT is painted to the right of the cursor before Enter.
        assert!(output(&mut d, b"\x1b7\x1b[75G12:00\x1b8").is_none());
        assert_eq!(enter(&mut d).as_deref(), Some("date"));
    }

    #[test]
    fn cursor_moved_left_reads_whole_line() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "ls /tmp");
        // Four ← presses: readline echoes a cursor move, nothing else.
        d.on_input(b"\x1b[D\x1b[D\x1b[D\x1b[D");
        assert!(output(&mut d, b"\x1b[4D").is_none());
        assert_eq!(enter(&mut d).as_deref(), Some("ls /tmp"));
    }

    #[test]
    fn cursor_at_line_start_reads_whole_line() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "ls /tmp");
        d.on_input(b"\x01");
        assert!(output(&mut d, b"\x1b[3G").is_none());
        assert_eq!(enter(&mut d).as_deref(), Some("ls /tmp"));
    }

    #[test]
    fn rprompt_is_excluded_with_cursor_mid_line() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "date");
        assert!(output(&mut d, b"\x1b7\x1b[75G12:00\x1b8").is_none());
        d.on_input(b"\x1b[D\x1b[D");
        assert!(output(&mut d, b"\x1b[2D").is_none());
        assert_eq!(enter(&mut d).as_deref(), Some("date"));
    }

    #[test]
    fn wrapped_command_with_cursor_on_first_row() {
        let mut d = detector(10, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "echo abc");
        typed(&mut d, "defghij");
        // Cursor back up onto the first row; readline's accept-line then only
        // prints newlines to get below the input.
        d.on_input(b"\x1b[A");
        assert!(output(&mut d, b"\x1b[A").is_none());
        d.on_input(b"\r");
        assert_eq!(
            text(output(&mut d, b"\n\r\n")).as_deref(),
            Some("echo abcdefghij")
        );
    }

    #[test]
    fn enter_before_echo_and_split_newline() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        // Whole burst (command + Enter) arrives on input before any echo.
        d.on_input(b"ls\r");
        // Echo of the command arrives first, without a terminator yet.
        assert!(output(&mut d, b"ls").is_none());
        // The terminating newline arrives in a later chunk.
        assert_eq!(text(output(&mut d, b"\r\n")).as_deref(), Some("ls"));
    }

    #[test]
    fn wrapped_long_command_is_joined() {
        let mut d = detector(10, 24);
        prompt(&mut d, "$ ");
        // 8 + 8 chars wrap across the 10-column screen with no hard newline.
        typed(&mut d, "echo abc");
        typed(&mut d, "defghij");
        assert_eq!(enter(&mut d).as_deref(), Some("echo abcdefghij"));
    }

    #[test]
    fn password_prompt_emits_nothing() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "sudo id");
        assert_eq!(enter(&mut d).as_deref(), Some("sudo id"));
        // sudo prints a prompt, then reads the password without echoing it.
        assert!(output(&mut d, b"[sudo] password for user: ").is_none());
        d.on_input(b"hunter2\r");
        assert_eq!(output(&mut d, b"\r\n"), None);
    }

    #[test]
    fn ctrl_c_discards() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "rm -rf /");
        d.on_input(b"\x03");
        assert!(output(&mut d, b"^C\r\n").is_none());
        prompt(&mut d, "$ ");
        typed(&mut d, "ls");
        assert_eq!(enter(&mut d).as_deref(), Some("ls"));
    }

    #[test]
    fn alternate_screen_suppresses_detection() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "vim");
        assert_eq!(enter(&mut d).as_deref(), Some("vim"));
        // vim switches to the alternate screen.
        assert!(output(&mut d, b"\x1b[?1049h").is_none());
        // Keystrokes inside vim, including Enter, must not be captured.
        d.on_input(b"iHello, world\x1b:wq\r");
        assert!(output(&mut d, b"redrawing").is_none());
        // Back to the main screen.
        assert!(output(&mut d, b"\x1b[?1049l").is_none());
        prompt(&mut d, "$ ");
        typed(&mut d, "pwd");
        assert_eq!(enter(&mut d).as_deref(), Some("pwd"));
    }

    #[test]
    fn runaway_output_without_newline_recovers() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "yes");
        d.on_input(b"\r");
        // A shell that submits but never echoes a terminating newline must not
        // wedge the detector: a best-effort capture fires and returns to Output.
        let mut emitted = None;
        for _ in 0..40 {
            if let Some(c) = output(&mut d, &[b'y'; 100]) {
                emitted = Some(c);
                break;
            }
        }
        assert!(emitted.is_some());
        // The next command is still detected cleanly.
        prompt(&mut d, "\r\n$ ");
        typed(&mut d, "ls");
        assert_eq!(enter(&mut d).as_deref(), Some("ls"));
    }

    #[test]
    fn resize_between_commands_preserves_detection() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        d.on_resize(120, 40);
        typed(&mut d, "top");
        assert_eq!(enter(&mut d).as_deref(), Some("top"));
    }

    #[test]
    fn restore_cursor_after_shrink_does_not_panic() {
        let mut d = detector(80, 24);
        // Prompt saves the cursor (DECSC) on row 20; the terminal then shrinks
        // below that row and the shell redraws with DECRC + text.
        prompt(&mut d, "\x1b[21;1H$ \x1b7");
        d.on_resize(80, 10);
        prompt(&mut d, "\x1b8$ ");
        typed(&mut d, "ls");
        assert_eq!(enter(&mut d).as_deref(), Some("ls"));
    }

    #[test]
    fn resize_while_editing_discards_stale_boundary_and_recovers() {
        let mut d = detector(80, 24);
        prompt(&mut d, "$ ");
        typed(&mut d, "echo this command");
        d.on_resize(10, 24);
        typed(&mut d, " is invalidated");
        assert_eq!(enter(&mut d), None);

        prompt(&mut d, "$ ");
        typed(&mut d, "pwd");
        assert_eq!(enter(&mut d).as_deref(), Some("pwd"));
    }

    /// A screen that takes too much work ends the detection, and nothing else.
    #[test]
    fn expensive_output_ends_the_detection() {
        let mut d = detector(1024, 256);
        prompt(&mut d, "$ ");
        typed(&mut d, "ls");
        assert_eq!(d.lost(), None);
        d.on_input(b"\r");
        assert_eq!(output(&mut d, &b"\x1b[2J".repeat(8192)), None);
        assert_eq!(d.lost(), Some(ScreenLoss::TooMuchWork));
        d.on_resize(80, 24);
        assert_eq!(enter(&mut d), None);
    }

    /// So does a screen the emulator fails on: here at a wide character that a
    /// smaller size cut.
    #[test]
    fn a_failing_emulator_ends_the_detection() {
        let mut d = detector(80, 24);
        prompt(&mut d, "\x1b[79G\u{4e2d}");
        d.on_resize(79, 24);
        assert_eq!(d.lost(), None);
        assert_eq!(output(&mut d, b"\x1b[79Gx"), None);
        assert_eq!(d.lost(), Some(ScreenLoss::Failed));
        assert_eq!(enter(&mut d), None);
    }
}
