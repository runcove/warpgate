use std::sync::Arc;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::warn;
use warpgate_db_entities::Recording::RecordingKind;

use super::{Recorder, Result};
use crate::protocols::{ScreenLoss, ScreenRoom, TerminalScreen, sane_terminal_size};
use crate::recordings::RecordingWriterOpener;
use crate::recordings::writer::NDJsonRecordingWriter;

/// Bytes of data.ndjson between keyframes
const MAX_GOP_BYTES: usize = 256_000;
const MAX_GOP_SECONDS: f32 = 10.0;
/// Seconds between keyframes at least: one can be hundreds of times the size of
/// the output, or of the change of size, that it follows.
const MIN_GOP_SECONDS: f32 = 1.0;

#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
pub enum TerminalRecordingStreamId {
    Input,
    #[default]
    Output,
    Error,
}

impl TerminalRecordingStreamId {
    pub const fn from_usual_fd_number(fd: u8) -> Option<Self> {
        match fd {
            0 => Some(Self::Input),
            1 => Some(Self::Output),
            2 => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(untagged)]
pub enum TerminalRecordingItem {
    Snapshot {
        time: f32,
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        snapshot: Bytes,
    },
    Data {
        time: f32,
        #[serde(default)]
        stream: TerminalRecordingStreamId,
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        data: Bytes,
        /// Set on the item holding the command of an exec request. Its stream is
        /// `Input`, which a reader that does not know this field does not show.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        command: bool,
    },
    PtyResize {
        time: f32,
        cols: u32,
        rows: u32,
    },
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum IndexEntry {
    /// Playback time and byte offset into `data.ndjson` of a snapshot item.
    Keyframe { time: f32, offset: usize },
    /// A terminal size change; the player restores a snapshot at the size it was taken.
    Resize { time: f32, cols: u32, rows: u32 },
    /// Final line, written on finalize, carrying the true total duration.
    End { time: f32 },
}

struct RecorderState {
    /// What snapshots are made of. Without it there are no more of them: the
    /// recording is as complete, and playback seeks from the last one before,
    /// or from the start.
    screen: Option<TerminalScreen>,
    /// Current data.ndjson writer position
    offset: usize,
    bytes_since_keyframe: usize,
    last_keyframe_time: Option<f32>,
    /// The size changed since the last keyframe.
    resized: bool,
    duration: f32,
    /// The size last recorded, if this channel has a PTY.
    size: Option<(u32, u32)>,
}

impl Default for RecorderState {
    fn default() -> Self {
        Self {
            screen: Some(TerminalScreen::default()),
            offset: 0,
            bytes_since_keyframe: 0,
            last_keyframe_time: None,
            resized: false,
            duration: 0.0,
            size: None,
        }
    }
}

impl RecorderState {
    /// Ends the snapshots, as the screen no longer is what the client sees.
    fn drop_screen(&mut self, loss: ScreenLoss) {
        self.screen = None;
        warn!(
            "The recording of this terminal goes on without snapshots of its screen, so seeking in it is slower: {loss}"
        );
    }
}

pub struct TerminalRecorder {
    data_writer: Arc<NDJsonRecordingWriter>,
    index_writer: Arc<NDJsonRecordingWriter>,
    started_at: Instant,
    state: Arc<Mutex<RecorderState>>,
}

fn sane_size(cols: u32, rows: u32) -> (u16, u16) {
    sane_terminal_size(
        u16::try_from(cols).unwrap_or(u16::MAX),
        u16::try_from(rows).unwrap_or(u16::MAX),
    )
}

impl TerminalRecorder {
    /// Reports this recording's failure (`cause`, typically the error a write
    /// returned) with the pinned [`crate::recordings::log_text::SESSION_RECORDING_FAILED`]
    /// line, unless it was already reported. Returns whether the session must now be
    /// closed (`--recordings-refuse-unrecorded-sessions`).
    pub fn write_failed(&self, cause: &dyn std::fmt::Display) -> bool {
        self.data_writer.write_failed(cause)
    }

    /// Writes an empty line to the index (which readers skip) and waits for it, and
    /// everything recorded before it, to reach the files: a recording that cannot be
    /// written then fails before anything of its session reaches the target.
    pub async fn write_header(&self) -> Result<()> {
        self.index_writer.write_empty_line().await?;
        self.index_writer.flush().await?;
        self.data_writer.flush().await
    }

    /// Counts the screen that snapshots are made of in `room` from now on: to be
    /// called before anything is recorded. `size` is that of the terminal; a
    /// channel without one needs no screen.
    pub async fn count_screen(&self, size: Option<(u32, u32)>, room: Box<dyn ScreenRoom>) {
        let mut st = self.state.lock().await;
        st.screen = None;
        if let Some((cols, rows)) = size {
            let (cols, rows) = sane_size(cols, rows);
            st.screen = TerminalScreen::counted(cols, rows, room);
            if st.screen.is_none() {
                st.drop_screen(ScreenLoss::NoRoom);
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn has_screen(&self) -> bool {
        self.state.lock().await.screen.is_some()
    }

    fn get_time(&self) -> f32 {
        self.started_at.elapsed().as_secs_f32()
    }

    async fn write_data_item(
        &self,
        st: &mut RecorderState,
        item: &TerminalRecordingItem,
    ) -> Result<()> {
        let len = self.data_writer.write_json_line(item).await?;
        st.offset += len;
        st.bytes_since_keyframe += len;
        Ok(())
    }

    pub async fn write(&self, stream: TerminalRecordingStreamId, data: &[u8]) -> Result<()> {
        self.write_data(stream, data, false).await
    }

    /// Records the command of an exec request.
    pub async fn write_command(&self, command: &[u8]) -> Result<()> {
        self.write_data(TerminalRecordingStreamId::Input, command, true)
            .await
    }

    async fn write_data(
        &self,
        stream: TerminalRecordingStreamId,
        data: &[u8],
        command: bool,
    ) -> Result<()> {
        let mut st = self.state.lock().await;

        let time = self.get_time();
        st.duration = st.duration.max(time);

        let shown = stream != TerminalRecordingStreamId::Input;
        let item = TerminalRecordingItem::Data {
            time,
            stream,
            data: Bytes::from(data.to_vec()),
            command,
        };
        // Before the screen, which can take a while: this must not get lost.
        self.write_data_item(&mut st, &item).await?;
        let followed = match st.screen.as_mut().filter(|_| shown) {
            Some(screen) => screen.feed(data).await,
            None => Ok(()),
        };
        if let Err(loss) = followed {
            st.drop_screen(loss);
        }
        self.maybe_keyframe(&mut st, time).await?;
        Ok(())
    }

    pub async fn write_pty_resize(&self, cols: u32, rows: u32) -> Result<()> {
        let mut st = self.state.lock().await;
        let time = self.get_time();
        st.duration = st.duration.max(time);
        let (cols, rows) = sane_size(cols, rows);
        let followed = st
            .screen
            .as_mut()
            .map_or(Ok(()), |screen| screen.resize(cols, rows));
        if let Err(loss) = followed {
            st.drop_screen(loss);
        }
        let (cols, rows) = (u32::from(cols), u32::from(rows));
        st.resized |= st.size.replace((cols, rows)) != Some((cols, rows));

        let item = TerminalRecordingItem::PtyResize { time, rows, cols };
        self.write_data_item(&mut st, &item).await?;
        self.write_index_item(&IndexEntry::Resize { time, cols, rows })
            .await?;

        self.maybe_keyframe(&mut st, time).await
    }

    async fn write_index_item(&self, item: &IndexEntry) -> Result<()> {
        self.index_writer.write_json_line(item).await?;
        Ok(())
    }

    async fn maybe_keyframe(&self, st: &mut RecorderState, time: f32) -> Result<()> {
        let since = st.last_keyframe_time.map_or(f32::MAX, |last| time - last);
        // A changed size has a snapshot of its own as soon as there may be one.
        let due = since >= MAX_GOP_SECONDS
            || (since >= MIN_GOP_SECONDS
                && (st.resized || st.bytes_since_keyframe >= MAX_GOP_BYTES));
        if !due {
            return Ok(());
        }
        self.write_keyframe(st, time).await
    }

    async fn write_keyframe(&self, st: &mut RecorderState, time: f32) -> Result<()> {
        let Some(screen) = st.screen.as_ref().filter(|_| st.size.is_some()) else {
            return Ok(());
        };
        let snapshot = match screen.snapshot() {
            Ok(snapshot) => Bytes::from(snapshot),
            Err(loss) => {
                st.drop_screen(loss);
                return Ok(());
            }
        };

        // Index the checkpoint at the offset where this snapshot line will start
        let offset = st.offset;
        let item = TerminalRecordingItem::Snapshot { time, snapshot };
        self.write_data_item(st, &item).await?;
        st.bytes_since_keyframe = 0;
        st.last_keyframe_time = Some(time);
        st.resized = false;
        self.write_index_item(&IndexEntry::Keyframe { time, offset })
            .await
    }
}

impl Drop for TerminalRecorder {
    fn drop(&mut self) {
        let state = self.state.clone();
        let index_writer = self.index_writer.clone();

        tokio::spawn(async move {
            let entry = IndexEntry::End {
                time: state.lock().await.duration,
            };
            if let Err(error) = index_writer.write_json_line(&entry).await {
                index_writer.write_failed(&error);
            }
        });
    }
}

impl Recorder for TerminalRecorder {
    fn kind() -> RecordingKind {
        RecordingKind::Terminal
    }

    async fn new(opener: &RecordingWriterOpener) -> Result<Self> {
        let index_writer = opener.open_index().await?;
        index_writer
            .write_json_line(&IndexEntry::Keyframe {
                time: 0.0,
                offset: 0,
            })
            .await?;
        Ok(Self {
            data_writer: Arc::new(opener.open_ndjson_data().await?),
            index_writer: Arc::new(index_writer),
            started_at: Instant::now(),
            state: Arc::new(Mutex::new(RecorderState::default())),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Untagged variants ignore unknown fields, so the item shapes must stay distinct
    /// enough that a line only ever matches the variant it was written as.
    #[test]
    fn items_do_not_match_each_others_shapes() {
        for item in [
            TerminalRecordingItem::Snapshot {
                time: 1.0,
                snapshot: Bytes::from_static(b"\x1b[2J"),
            },
            TerminalRecordingItem::Data {
                time: 2.0,
                stream: TerminalRecordingStreamId::Error,
                data: Bytes::from_static(b"boom"),
                command: false,
            },
            TerminalRecordingItem::Data {
                time: 2.0,
                stream: TerminalRecordingStreamId::Input,
                data: Bytes::from_static(b"ls -la"),
                command: true,
            },
            TerminalRecordingItem::PtyResize {
                time: 3.0,
                cols: 100,
                rows: 40,
            },
        ] {
            let json = serde_json::to_string(&item).expect("serialize");
            let parsed: TerminalRecordingItem = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(
                std::mem::discriminant(&item),
                std::mem::discriminant(&parsed),
                "{json} round-tripped into a different variant"
            );
        }
    }

    /// The command is an `Input` item with one more field, so a reader without
    /// that field reads it as input; other items are written without it.
    #[test]
    fn a_command_is_an_input_item_with_a_mark() {
        let json = |stream, command| {
            serde_json::to_value(TerminalRecordingItem::Data {
                time: 0.0,
                stream,
                data: Bytes::from_static(b"ls"),
                command,
            })
            .expect("serialize")
        };
        assert_eq!(
            json(TerminalRecordingStreamId::Input, true),
            serde_json::json!({"time": 0.0, "stream": "Input", "data": "bHM=", "command": true})
        );
        assert_eq!(
            json(TerminalRecordingStreamId::Output, false),
            serde_json::json!({"time": 0.0, "stream": "Output", "data": "bHM="})
        );
    }
}
