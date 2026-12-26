use std::ops::ControlFlow;

use tracing::info;
use uuid::Uuid;
use warpgate_common::helpers::logging::{WITHHELD, command_program};
use warpgate_core::recordings::{TerminalRecorder, TerminalRecordingStreamId};

use crate::command_detector::CommandDetector;
use crate::common::PtyRequest;

/// Encapsulates channel recording and command detection
pub struct ChannelAudit {
    channel_id: Uuid,
    recorder: Option<TerminalRecorder>,
    /// Input received while the recording waits to start (see
    /// [`Self::await_recorder`]); `None` otherwise.
    pending_input: Option<Vec<u8>>,
    /// The exec request's command, until the recording starts.
    exec_command: Option<String>,
    detector: Option<CommandDetector>,
}

impl ChannelAudit {
    pub const fn new(channel_id: Uuid) -> Self {
        Self {
            channel_id,
            recorder: None,
            pending_input: None,
            exec_command: None,
            detector: None,
        }
    }

    /// The channel's recording starts later, once its target session exists.
    /// Input received until then still reaches the target, so it is held and
    /// written to the recording when it starts (see
    /// [`Self::take_pending_input`]).
    pub fn await_recorder(&mut self) {
        if self.recorder.is_none() && self.pending_input.is_none() {
            self.pending_input = Some(vec![]);
        }
    }

    /// The input held since [`Self::await_recorder`], and stop holding it.
    /// The caller writes it to the recording before attaching it, or drops it
    /// when the recording did not start.
    pub fn take_pending_input(&mut self) -> Vec<u8> {
        self.pending_input.take().unwrap_or_default()
    }

    /// The command the channel's recording has to start with.
    pub fn set_exec_command(&mut self, command: String) {
        self.exec_command = Some(command);
    }

    /// The command set by [`Self::set_exec_command`], for the caller to write to
    /// the recording before any input.
    pub const fn take_exec_command(&mut self) -> Option<String> {
        self.exec_command.take()
    }

    pub fn set_recorder(&mut self, recorder: TerminalRecorder) {
        self.pending_input = None;
        self.recorder = Some(recorder);
    }

    pub fn start_command_detection(&mut self, cols: u16, rows: u16) {
        self.detector = Some(CommandDetector::new(cols, rows));
    }

    // Each `on_*` returns `Break` when the recording just failed and unrecorded
    // sessions are refused: the caller must then close the session without
    // forwarding the data. The failure itself is logged (once per recording) by
    // the recorder; the channel goes on unrecorded otherwise.

    pub async fn on_input(&mut self, data: &[u8]) -> ControlFlow<()> {
        let flow = self.record(TerminalRecordingStreamId::Input, data).await;
        if let Some(detector) = self.detector.as_mut() {
            detector.on_input(data);
        }
        flow
    }

    pub async fn on_output(&mut self, data: &[u8]) -> ControlFlow<()> {
        let flow = self.record(TerminalRecordingStreamId::Output, data).await;
        if let Some(detector) = self.detector.as_mut()
            && let Some(command) = detector.on_output(data)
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
        flow
    }

    pub async fn on_error_output(&mut self, data: &[u8]) -> ControlFlow<()> {
        self.record(TerminalRecordingStreamId::Error, data).await
    }

    pub async fn on_resize(&mut self, pty: &PtyRequest) -> ControlFlow<()> {
        let result = match self.recorder.as_ref() {
            Some(recorder) => {
                recorder
                    .write_pty_resize(pty.col_width, pty.row_height)
                    .await
            }
            None => Ok(()),
        };
        if let Some(detector) = self.detector.as_mut() {
            let (cols, rows) = pty.screen_size();
            detector.on_resize(cols, rows);
        }
        self.check(result)
    }

    /// Waits for the recording's first writes to reach its files (see
    /// [`TerminalRecorder::write_header`]); `Break` as for the `on_*` calls.
    pub async fn write_recording_header(&mut self) -> ControlFlow<()> {
        let result = match self.recorder.as_ref() {
            Some(recorder) => recorder.write_header().await,
            None => Ok(()),
        };
        self.check(result)
    }

    async fn record(&mut self, stream: TerminalRecordingStreamId, data: &[u8]) -> ControlFlow<()> {
        let result = match (self.recorder.as_ref(), self.pending_input.as_mut(), stream) {
            (Some(recorder), _, stream) => recorder.write(stream, data).await,
            (None, Some(input), TerminalRecordingStreamId::Input) => {
                input.extend_from_slice(data);
                Ok(())
            }
            _ => Ok(()),
        };
        self.check(result)
    }

    /// A failed write reports the recording's failure and stops recording the channel.
    fn check(&mut self, result: warpgate_core::recordings::Result<()>) -> ControlFlow<()> {
        let Err(error) = result else {
            return ControlFlow::Continue(());
        };
        let Some(recorder) = self.recorder.take() else {
            return ControlFlow::Continue(());
        };
        if recorder.write_failed(&error) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;

    use uuid::Uuid;

    use super::{ChannelAudit, WITHHELD};

    #[tokio::test]
    async fn input_is_held_only_while_the_recording_is_awaited() {
        let mut audit = ChannelAudit::new(Uuid::new_v4());
        assert_eq!(audit.on_input(b"before").await, ControlFlow::Continue(()));
        audit.await_recorder();
        assert_eq!(audit.on_input(b"ab").await, ControlFlow::Continue(()));
        assert_eq!(audit.on_output(b"output").await, ControlFlow::Continue(()));
        assert_eq!(audit.on_input(b"cd").await, ControlFlow::Continue(()));
        assert_eq!(audit.take_pending_input(), b"abcd");
        // Taken: no longer held.
        assert_eq!(audit.on_input(b"after").await, ControlFlow::Continue(()));
        assert!(audit.take_pending_input().is_empty());
    }

    /// Shows `prompt`, types `line` with the shell's echo and presses Enter.
    async fn submit(audit: &mut ChannelAudit, prompt: &str, line: &str) {
        let _ = audit.on_output(prompt.as_bytes()).await;
        let _ = audit.on_input(line.as_bytes()).await;
        let _ = audit.on_output(line.as_bytes()).await;
        let _ = audit.on_input(b"\r").await;
        let _ = audit.on_output(b"\r\n").await;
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
        let _ = audit.on_output(prompt.as_bytes()).await;
        let _ = audit.on_input(b"\x12x").await;
        let screen = format!("\r{SEARCH}{ARGUMENTS}");
        let _ = audit.on_output(screen.as_bytes()).await;
        let _ = audit.on_input(b"\r").await;
        let _ = audit.on_output(b"\r\n").await;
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
}
