use bytes::Bytes;
use tracing::{info, warn};
use uuid::Uuid;
use warpgate_common::helpers::logging::{WITHHELD, command_program};
use warpgate_core::ScreenLoss;
use warpgate_core::recordings::{self, TerminalRecorder, TerminalRecordingStreamId};

use crate::command_detector::CommandDetector;
use crate::common::PtyRequest;
use crate::input_budget::{Budget, Share};

/// Encapsulates channel recording and command detection
pub struct ChannelAudit {
    channel_id: Uuid,
    recording: Recording,
    /// The exec request's command, until the recording starts.
    exec_command: Option<String>,
    detector: Option<CommandDetector>,
}

enum Recording {
    Off,
    /// The recording starts later. Input received until then is held here,
    /// and recorded and forwarded to the target once it has started
    Pending(Vec<HeldInput>),
    On(TerminalRecorder),
}

/// What a client sent on a channel whose recording had not started yet
pub(crate) enum HeldInput {
    Data(Bytes),
    Eof,
}

impl ChannelAudit {
    pub const fn new(channel_id: Uuid) -> Self {
        Self {
            channel_id,
            recording: Recording::Off,
            exec_command: None,
            detector: None,
        }
    }

    pub fn await_recorder(&mut self) {
        if matches!(self.recording, Recording::Off) {
            self.recording = Recording::Pending(vec![]);
        }
    }

    /// Whether the channel's recording starts later, so its input is held
    pub(crate) const fn holds_input(&self) -> bool {
        matches!(self.recording, Recording::Pending(_))
    }

    /// Holds `input` until [`Self::take_held_input`]
    pub(crate) fn hold_input(&mut self, input: HeldInput) {
        if let Recording::Pending(held) = &mut self.recording {
            held.push(input);
        }
    }

    /// Drops the held input and goes on waiting, so what still arrives is held
    /// rather than forwarded unrecorded
    pub(crate) fn drop_held_input(&mut self) {
        if let Recording::Pending(held) = &mut self.recording {
            held.clear();
        }
    }

    /// Ends the wait for a recording. The held input is returned in arrival
    /// order; the caller records each piece before it forwards it.
    pub(crate) fn take_held_input(&mut self) -> Vec<HeldInput> {
        match std::mem::replace(&mut self.recording, Recording::Off) {
            Recording::Pending(held) => held,
            recording => {
                self.recording = recording;
                vec![]
            }
        }
    }

    /// The command the channel's recording has to start with.
    pub(crate) fn set_exec_command(&mut self, command: String) {
        self.exec_command = Some(command);
    }

    /// The command set by [`Self::set_exec_command`], for the caller to write to
    /// the recording before any input.
    pub(crate) const fn take_exec_command(&mut self) -> Option<String> {
        self.exec_command.take()
    }

    /// `None` when recording is disabled
    pub fn set_recorder(&mut self, recorder: Option<TerminalRecorder>) {
        self.recording = recorder.map_or(Recording::Off, Recording::On);
    }

    /// Reports a failed write with the one pinned line, once per recording.
    /// When unrecorded sessions are refused the error is returned, so the session
    /// closes; otherwise the failure is only logged and the channel goes on
    /// unrecorded.
    fn failed(recorder: &TerminalRecorder, error: recordings::Error) -> recordings::Result<()> {
        if recorder.write_failed(&error) {
            Err(error)
        } else {
            Ok(())
        }
    }

    /// Whether the channel has a live recording.
    pub const fn is_recording(&self) -> bool {
        matches!(self.recording, Recording::On(_))
    }

    /// Waits for the recording's first writes to reach its files (see
    /// [`TerminalRecorder::write_header`]); `Err` as for the `on_*` calls.
    pub async fn write_recording_header(&mut self) -> recordings::Result<()> {
        let Recording::On(recorder) = &self.recording else {
            return Ok(());
        };
        match recorder.write_header().await {
            Ok(()) => Ok(()),
            Err(error) => {
                let result = Self::failed(recorder, error);
                // The recording has failed for good: nothing more is written to it.
                self.recording = Recording::Off;
                result
            }
        }
    }

    /// Detects the commands from now on, on a screen that counts for no user:
    /// a session in the browser.
    pub fn start_command_detection(&mut self, cols: u16, rows: u16) {
        self.start_counted_command_detection(cols, rows, Budget::new(usize::MAX).share());
    }

    /// Detects the commands from now on, on a screen counted in `share`.
    /// Without room for that, the log says that they are not detected.
    pub(crate) fn start_counted_command_detection(&mut self, cols: u16, rows: u16, share: Share) {
        self.detector = CommandDetector::new(cols, rows, share);
        if self.detector.is_none() {
            self.warn_undetected(ScreenLoss::NoRoom);
        }
    }

    /// Ends the detection if it lost its screen, and says so.
    fn check_detector(&mut self) {
        if let Some(loss) = self.detector.as_ref().and_then(CommandDetector::lost) {
            self.detector = None;
            self.warn_undetected(loss);
        }
    }

    fn warn_undetected(&self, loss: ScreenLoss) {
        let why = if loss == ScreenLoss::NoRoom {
            ", as this user's connections hold as much memory as one user may on this node, or those with one ticket as much as it may"
        } else {
            ""
        };
        warn!(
            channel_id=%self.channel_id,
            "Commands are not detected in this terminal from now on: {loss}{why}"
        );
    }

    pub async fn on_input(&mut self, data: &[u8]) -> recordings::Result<()> {
        self.record(TerminalRecordingStreamId::Input, data).await?;
        if let Some(detector) = self.detector.as_mut() {
            detector.on_input(data);
        }
        Ok(())
    }

    pub async fn on_output(&mut self, data: &[u8]) -> recordings::Result<()> {
        self.record(TerminalRecordingStreamId::Output, data).await?;
        if let Some(detector) = self.detector.as_mut()
            && let Some(command) = detector.on_output(data).await
        {
            // After a history search the text can start at an argument.
            let program = if command.searched {
                WITHHELD
            } else {
                command_program(&command.text)
            };
            info!(
                channel_id=%self.channel_id,
                command=%program,
                command_length=command.text.len(),
                "Shell command"
            );
        }
        self.check_detector();
        Ok(())
    }

    pub async fn on_error_output(&mut self, data: &[u8]) -> recordings::Result<()> {
        self.record(TerminalRecordingStreamId::Error, data).await
    }

    pub async fn on_resize(&mut self, pty: &PtyRequest) -> recordings::Result<()> {
        let result = if let Recording::On(recorder) = &self.recording {
            recorder
                .write_pty_resize(pty.col_width, pty.row_height)
                .await
                .or_else(|error| Self::failed(recorder, error))
        } else {
            Ok(())
        };
        result?;
        if let Some(detector) = self.detector.as_mut() {
            let (cols, rows) = pty.screen_size();
            detector.on_resize(cols, rows);
        }
        self.check_detector();
        Ok(())
    }

    async fn record(
        &mut self,
        stream: TerminalRecordingStreamId,
        data: &[u8],
    ) -> recordings::Result<()> {
        match &self.recording {
            Recording::On(recorder) => match recorder.write(stream, data).await {
                Ok(()) => Ok(()),
                Err(error) => {
                    let result = Self::failed(recorder, error);
                    // The recording has failed for good: nothing more is written to it.
                    self.recording = Recording::Off;
                    result
                }
            },
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use uuid::Uuid;

    use super::{ChannelAudit, WITHHELD};

    /// Shows `prompt`, types `line` with the shell's echo and presses Enter.
    async fn submit(audit: &mut ChannelAudit, prompt: &str, line: &str) {
        audit.on_output(prompt.as_bytes()).await.unwrap();
        audit.on_input(line.as_bytes()).await.unwrap();
        audit.on_output(line.as_bytes()).await.unwrap();
        audit.on_input(b"\r").await.unwrap();
        audit.on_output(b"\r\n").await.unwrap();
    }

    /// The `command` and `command_length` logged for `channel`, once `marker` is
    /// known to be in no log line at all.
    fn logged_commands(channel: Uuid, marker: &str) -> Vec<(String, String)> {
        let channel = channel.to_string();
        let events = warpgate_core::recordings::test_support::log_events()
            .lock()
            .unwrap()
            .clone();
        assert!(
            !format!("{events:?}").contains(marker),
            "{marker} is logged"
        );
        events
            .iter()
            .filter(|values| values.get("channel_id") == Some(&channel))
            .map(|values| (values["command"].clone(), values["command_length"].clone()))
            .collect()
    }

    /// Each line submitted at a prompt is logged as a known program or as
    /// withheld, with its length.
    #[tokio::test]
    async fn a_shell_command_is_logged_without_its_text() {
        const LINES: &[(&str, &str, &str)] = &[
            ("$ ", "mysql -phunter2typed", "mysql"),
            // A command continued on the next line.
            ("$ ", "mysql -u root \\", "mysql"),
            ("> ", "-phunter2typed", WITHHELD),
            ("$ ", "--token \\", WITHHELD),
            ("> ", "hunter2typed", WITHHELD),
            ("$ ", "cat > key <<EOF", "cat"),
            ("> ", "hunter2typed is the key", WITHHELD),
            ("> ", "EOF", WITHHELD),
            ("$ ", "KEY=my\u{a0}hunter2typed deploy", WITHHELD),
            ("$ ", "KEY=my hunter2typed deploy", WITHHELD),
            ("$ ", "KEY= hunter2typed deploy", WITHHELD),
            // A token of 20 characters.
            ("$ ", "hunter2typed01234567", WITHHELD),
            ("$ ", "/usr/bin/git status", "git"),
            ("$ ", "./deploy.sh hunter2typed", WITHHELD),
            ("$ ", "GIT hunter2typed", WITHHELD),
        ];
        warpgate_core::recordings::test_support::log_events();
        let channel = Uuid::new_v4();
        let mut audit = ChannelAudit::new(channel);
        audit.start_command_detection(80, 40);
        for (prompt, line, _) in LINES {
            submit(&mut audit, prompt, line).await;
        }

        let expected: Vec<_> = LINES
            .iter()
            .map(|(_, line, program)| ((*program).to_owned(), line.len().to_string()))
            .collect();
        assert_eq!(logged_commands(channel, "hunter2typed"), expected);
    }

    /// During a history search the screen shows the search in place of the
    /// prompt, so what stands where the command began can be an argument, here
    /// one that is also a program's name.
    #[tokio::test]
    async fn a_command_from_a_history_search_is_withheld() {
        const SEARCH: &str = "(reverse-i-search)`x': mysql ";
        const ARGUMENTS: &str = "git hunter2searched";
        warpgate_core::recordings::test_support::log_events();
        let channel = Uuid::new_v4();
        let mut audit = ChannelAudit::new(channel);
        audit.start_command_detection(80, 24);
        let prompt = format!("{:>1$}", "$ ", SEARCH.len());
        audit.on_output(prompt.as_bytes()).await.unwrap();
        audit.on_input(b"\x12x").await.unwrap();
        let screen = format!("\r{SEARCH}{ARGUMENTS}");
        audit.on_output(screen.as_bytes()).await.unwrap();
        audit.on_input(b"\r").await.unwrap();
        audit.on_output(b"\r\n").await.unwrap();
        // The next line is an ordinary one again.
        submit(&mut audit, "$ ", "ls -la").await;

        assert_eq!(
            logged_commands(channel, "hunter2searched"),
            [
                (WITHHELD.to_owned(), ARGUMENTS.len().to_string()),
                ("ls".to_owned(), "6".to_owned())
            ]
        );
    }

    /// A terminal whose screen is lost says so once, and goes on.
    #[tokio::test]
    async fn a_lost_screen_is_logged_once() {
        warpgate_core::recordings::test_support::log_events();
        let channel = Uuid::new_v4();
        let mut audit = ChannelAudit::new(channel);
        audit.start_command_detection(1024, 256);
        let output = b"\x1b[2J".repeat(8192);
        for _ in 0..2 {
            audit.on_output(&output).await.unwrap();
        }
        let channel = channel.to_string();
        let events = warpgate_core::recordings::test_support::log_events()
            .lock()
            .unwrap()
            .clone();
        let lines: Vec<_> = events
            .iter()
            .filter(|values| values.get("channel_id") == Some(&channel))
            .map(|values| values["message"].as_str())
            .collect();
        assert!(
            matches!(lines.as_slice(), [line] if line.ends_with("takes too much work")),
            "{lines:?}"
        );
    }
}
