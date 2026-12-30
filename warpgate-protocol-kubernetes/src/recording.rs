use std::io::Read;
use std::sync::Arc;

use anyhow::Result;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::Instrument;
use warpgate_core::recordings::{NDJsonRecordingWriter, Recorder, RecordingWriterOpener};
use warpgate_db_entities::Recording::RecordingKind;

/// One recorded Kubernetes API request/response as stored in a data NDJSON line.
/// A request has two lines: its record without a response (`response_status` and
/// `response_body` null), written before it is sent, then the complete record.
/// `index.ndjson` names one of them: the complete record, or, once a request has
/// ended without a response, the first (see `UnansweredRequest`)
#[derive(Serialize, Deserialize, Debug)]
pub struct KubernetesRecordingItem {
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    pub request_method: String,
    pub request_path: String,
    pub request_headers: std::collections::HashMap<String, String>,
    #[serde(with = "warpgate_common::helpers::serde_base64")]
    pub request_body: Bytes,
    pub response_status: Option<u16>,
    #[serde(default, with = "response_body")]
    pub response_body: Option<Bytes>,
}

/// Base64. Recordings made before it was hold a list of numbers, which is still
/// read.
mod response_body {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};
    use warpgate_common::helpers::serde_base64;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Base64(#[serde(with = "serde_base64")] Bytes),
        Numbers(Vec<u8>),
    }

    #[allow(clippy::ref_option, reason = "serde passes the field by reference")]
    pub fn serialize<S: Serializer>(
        body: &Option<Bytes>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match body {
            Some(body) => serde_base64::serialize(body, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Bytes>, D::Error> {
        Ok(
            Option::<Stored>::deserialize(deserializer)?.map(|stored| match stored {
                Stored::Base64(body) => body,
                Stored::Numbers(body) => body.into(),
            }),
        )
    }
}

#[derive(Serialize)]
pub struct KubernetesIndexEntry {
    #[serde(with = "time::serde::rfc3339")]
    timestamp: OffsetDateTime,
    request_method: String,
    request_path: String,
    /// `None` for a request that ended without a response
    response_status: Option<u16>,
    offset: u64,
    length: usize,
}

/// Recorder for Kubernetes API sessions
pub struct KubernetesRecorder {
    writer: NDJsonRecordingWriter,
    index: NDJsonRecordingWriter,
    /// Start of the next data.ndjson line
    next_offset: Mutex<u64>,
}

impl KubernetesRecorder {
    /// Reports this recording's failure once (see
    /// [`NDJsonRecordingWriter::write_failed`]); returns whether unrecorded sessions
    /// are refused.
    pub fn write_failed(&self, cause: &dyn std::fmt::Display) -> bool {
        self.writer.write_failed(cause)
    }

    /// Waits for everything written to the data file so far to reach it.
    pub async fn flush(&self) -> Result<(), warpgate_core::recordings::Error> {
        self.writer.flush().await
    }

    /// Writes a request's data line with no response yet, before the request is
    /// sent. [`Self::record_response`] follows it with the complete line, which
    /// is then the one the index points to. Returns the index entry for this line,
    /// which is to be written only if no response follows (see
    /// `UnansweredRequest`).
    pub async fn record_request(
        &self,
        method: &str,
        path: &str,
        headers: std::collections::HashMap<String, String>,
        request_body: &[u8],
    ) -> Result<KubernetesIndexEntry, warpgate_core::recordings::Error> {
        let mut next_offset = self.next_offset.lock().await;
        let offset = *next_offset;
        let timestamp = OffsetDateTime::now_utc();
        let length = self
            .writer
            .write_json_line(&KubernetesRecordingItem {
                timestamp,
                request_method: method.to_string(),
                request_path: path.to_string(),
                request_headers: headers,
                request_body: Bytes::from(request_body.to_vec()),
                response_status: None,
                response_body: None,
            })
            .await?;
        *next_offset += length as u64;
        Ok(KubernetesIndexEntry {
            timestamp,
            request_method: method.to_string(),
            request_path: path.to_string(),
            response_status: None,
            offset,
            length,
        })
    }

    pub async fn record_response(
        &self,
        method: &str,
        path: &str,
        headers: std::collections::HashMap<String, String>,
        request_body: &[u8],
        status: u16,
        response_body: &[u8],
    ) -> Result<(), warpgate_core::recordings::Error> {
        let mut next_offset = self.next_offset.lock().await;
        let offset = *next_offset;
        let timestamp = OffsetDateTime::now_utc();
        let length = self
            .writer
            .write_json_line(&KubernetesRecordingItem {
                timestamp,
                request_method: method.to_string(),
                request_path: path.to_string(),
                request_headers: headers,
                request_body: Bytes::from(request_body.to_vec()),
                response_status: Some(status),
                response_body: Some(Bytes::from(response_body.to_vec())),
            })
            .await?;
        *next_offset += length as u64;
        self.index
            .write_json_line(&KubernetesIndexEntry {
                timestamp,
                request_method: method.to_string(),
                request_path: path.to_string(),
                response_status: Some(status),
                offset,
                length,
            })
            .await?;
        Ok(())
    }
}

impl Recorder for KubernetesRecorder {
    fn kind() -> RecordingKind {
        RecordingKind::Kubernetes
    }

    async fn new(opener: &RecordingWriterOpener) -> warpgate_core::recordings::Result<Self> {
        Ok(Self {
            writer: opener.open_ndjson_data().await?,
            index: opener.open_index().await?,
            next_offset: Mutex::new(0),
        })
    }
}

/// A recorded request that has no response yet. Dropped like that (the client went
/// away, the target did not answer, the session was closed), it writes the index
/// entry of the request's own line, so the request is still listed.
pub(crate) struct UnansweredRequest {
    pub(crate) recorder: Arc<KubernetesRecorder>,
    /// `None` until the request's line is written, and once it is answered
    pub(crate) entry: Option<KubernetesIndexEntry>,
}

impl Drop for UnansweredRequest {
    fn drop(&mut self) {
        let Some(entry) = self.entry.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let recorder = self.recorder.clone();
        runtime.spawn(
            async move {
                if let Err(error) = recorder.index.write_json_line(&entry).await {
                    recorder.write_failed(&error);
                }
            }
            .in_current_span(),
        );
    }
}

/// Decodes a gzip-encoded upstream response body for the recording. The proxy
/// forwards the body still encoded; only the recording stores it decoded.
///
/// An unencoded body is returned unchanged. A body in any encoding other than
/// `gzip`/`x-gzip`, one that decodes to more than `limit` bytes, or one that
/// fails to decode is recorded as empty: the recording doesn't store the
/// encoding, so encoded bytes would be unreadable there.
pub(crate) fn decode_response_body_for_recording(
    content_encoding: Option<&http::HeaderValue>,
    body: &Bytes,
    limit: usize,
) -> Bytes {
    let Some(encoding) = content_encoding.filter(|_| !body.is_empty()) else {
        return body.clone();
    };
    let encoding = encoding.to_str().unwrap_or_default().trim();
    if encoding.eq_ignore_ascii_case("identity") {
        return body.clone();
    }
    if !encoding.eq_ignore_ascii_case("gzip") && !encoding.eq_ignore_ascii_case("x-gzip") {
        tracing::debug!(
            encoding,
            "Unsupported response encoding, not recording the body"
        );
        return Bytes::new();
    }

    let max = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut decoded = Vec::new();
    match flate2::read::MultiGzDecoder::new(body.as_ref())
        .take(max)
        .read_to_end(&mut decoded)
    {
        Ok(_) if decoded.len() <= limit => Bytes::from(decoded),
        Ok(_) => {
            tracing::debug!(
                limit,
                "Decoded response body is over the limit, not recording it"
            );
            Bytes::new()
        }
        Err(error) => {
            tracing::warn!(%error, "Failed to decode gzip response body, not recording it");
            Bytes::new()
        }
    }
}

// ----------

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum SessionRecordingMetadata {
    #[serde(rename = "kubernetes-api")]
    Api,
    #[serde(rename = "kubernetes-exec")]
    Exec {
        namespace: String,
        pod: String,
        /// Absent when the client named no container (kubectl omits it for
        /// single-container pods and lets the API server choose).
        container: Option<String>,
        /// Full argv. `kubectl exec pod -- ls -la` sends one `command=` query
        /// parameter per element, and every one of them belongs here.
        command: Vec<String>,
    },
    #[serde(rename = "kubernetes-attach")]
    Attach {
        namespace: String,
        pod: String,
        container: Option<String>,
    },
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use bytes::Bytes;

    use super::decode_response_body_for_recording as decode;

    pub(crate) fn gzip_member(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn header(value: &'static str) -> http::HeaderValue {
        http::HeaderValue::from_static(value)
    }

    #[test]
    fn concatenated_members_decode_whole() {
        let body = Bytes::from(
            [
                gzip_member(b"one\n"),
                gzip_member(b"two\n"),
                gzip_member(b"three\n"),
            ]
            .concat(),
        );
        let out = decode(Some(&header("gzip")), &body, 1024);
        assert_eq!(out.as_ref(), b"one\ntwo\nthree\n");
    }

    #[test]
    fn unencoded_body_is_unchanged() {
        let body = Bytes::from_static(b"hello");
        assert_eq!(decode(None, &body, 1024), body);
        assert_eq!(decode(Some(&header("identity")), &body, 1024), body);
    }

    #[test]
    fn unsupported_encodings_are_recorded_empty() {
        let body = Bytes::from(gzip_member(b"hello"));
        assert!(decode(Some(&header("br")), &body, 1024).is_empty());
        assert!(decode(Some(&header("gzip, br")), &body, 1024).is_empty());
    }

    #[test]
    fn gzip_name_is_case_insensitive_and_x_gzip_is_accepted() {
        let body = Bytes::from(gzip_member(b"hello"));
        assert_eq!(
            decode(Some(&header("GZIP")), &body, 1024).as_ref(),
            b"hello"
        );
        assert_eq!(
            decode(Some(&header("x-gzip")), &body, 1024).as_ref(),
            b"hello"
        );
    }

    #[test]
    fn empty_body_stays_empty() {
        assert!(decode(Some(&header("gzip")), &Bytes::new(), 1024).is_empty());
    }

    #[test]
    fn decoded_size_is_limited() {
        let body = Bytes::from(gzip_member(&[b'x'; 11]));
        assert!(decode(Some(&header("gzip")), &body, 10).is_empty());
        let body = Bytes::from(gzip_member(&[b'x'; 10]));
        assert_eq!(decode(Some(&header("gzip")), &body, 10).len(), 10);
    }

    #[test]
    fn corrupt_gzip_is_recorded_empty() {
        let body = Bytes::from_static(b"definitely not gzip");
        assert!(decode(Some(&header("gzip")), &body, 1024).is_empty());
    }

    /// The response body is stored as base64; a line of an older recording, with
    /// a list of numbers, reads the same.
    #[test]
    fn a_response_body_is_stored_as_base64_and_read_in_both_forms() {
        use super::KubernetesRecordingItem;

        let item = |response_body| KubernetesRecordingItem {
            timestamp: time::OffsetDateTime::UNIX_EPOCH,
            request_method: "GET".into(),
            request_path: "/version".into(),
            request_headers: std::collections::HashMap::new(),
            request_body: Bytes::new(),
            response_status: Some(200),
            response_body,
        };
        let mut line = serde_json::to_value(item(Some(Bytes::from_static(b"{}\xff")))).unwrap();
        assert_eq!(line["response_body"], "e33/");
        for (stored, body) in [
            (serde_json::json!("e33/"), Some(&b"{}\xff"[..])),
            (serde_json::json!([123, 125, 255]), Some(b"{}\xff")),
            (serde_json::json!(""), Some(b"")),
            (serde_json::json!([]), Some(b"")),
            (serde_json::Value::Null, None),
        ] {
            line["response_body"] = stored;
            let read: KubernetesRecordingItem = serde_json::from_value(line.clone()).unwrap();
            assert_eq!(read.response_body.as_deref(), body);
        }
        let unanswered = serde_json::to_value(item(None)).unwrap();
        assert!(unanswered["response_body"].is_null());
    }

    /// A recordings service on a real disk root, for the recording tests.
    pub(crate) struct TestRecordings {
        pub(crate) recordings: warpgate_core::recordings::SessionRecordings,
        pub(crate) db: sea_orm::DatabaseConnection,
        pub(crate) id: warpgate_common::TargetSessionId,
        pub(crate) root: std::path::PathBuf,
        _dir: tempfile::TempDir,
    }

    /// Recordings on, with unrecorded sessions refused or not. With `start_fails`,
    /// a start fails for real: `--recordings-keep-group-read` with files secured,
    /// and the session's directory under the recordings root a symlink, which the
    /// start refuses to follow.
    pub(crate) async fn test_recordings(refuse: bool, start_fails: bool) -> TestRecordings {
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, Database, IntoActiveModel};
        use uuid::Uuid;
        use warpgate_common::{GlobalParams, NodeId, TargetId, TargetSessionId, UserSessionId};
        use warpgate_db_entities::Parameters::{
            self, ConfigMigrationValues, RecordingsDiskConfig, RecordingsStorageConfig,
            set_config_migration_values,
        };

        warpgate_core::recordings::test_support::log_events();
        let dir = tempfile::tempdir().unwrap();
        let id = TargetSessionId(Uuid::new_v4());
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        let root = dir.path().join("recordings");
        if start_fails {
            std::fs::create_dir_all(&root).unwrap();
            std::fs::create_dir_all(dir.path().join("elsewhere")).unwrap();
            std::os::unix::fs::symlink(dir.path().join("elsewhere"), root.join(id.to_string()))
                .unwrap();
        }
        let mut parameters = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        parameters.recordings_enable = Set(true);
        parameters.recordings_storage = Set(serde_json::to_string(&RecordingsStorageConfig::Disk(
            RecordingsDiskConfig {
                path: "recordings".into(),
            },
        ))
        .unwrap());
        parameters.update(&db).await.unwrap();
        warpgate_db_entities::TargetSession::ActiveModel {
            id: Set(id),
            user_session_id: Set(UserSessionId(Uuid::new_v4())),
            target_snapshot: Set("{}".into()),
            target_id: Set(TargetId(Uuid::new_v4())),
            started: Set(time::OffsetDateTime::now_utc()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let params = GlobalParams::new(dir.path().join("warpgate.yaml"), start_fails)
            .unwrap()
            .with_recordings_keep_group_read(start_fails)
            .with_refuse_unrecorded_sessions(refuse);
        TestRecordings {
            recordings: warpgate_core::recordings::SessionRecordings::new(
                db.clone(),
                &params,
                NodeId(Uuid::new_v4()),
            ),
            db,
            id,
            root,
            _dir: dir,
        }
    }

    pub(crate) fn owner() -> warpgate_core::recordings::RecordingOwner {
        warpgate_core::recordings::RecordingOwner {
            protocol: "kubernetes",
            user: "alice".into(),
            target: "cluster".into(),
        }
    }

    impl TestRecordings {
        /// Fails the open recording files, as a full disk would.
        pub(crate) fn fail(&self) {
            assert!(
                warpgate_core::recordings::test_support::fail_open_recording_files(&self.root) >= 1
            );
        }

        /// The one failed-recording line logged for this session, at `stage`.
        pub(crate) fn assert_one_failure_line(&self, stage: &str, required: bool) {
            assert_eq!(self.recordings.failed_recordings(), 1);
            let lines = warpgate_core::recordings::test_support::failed_recording_lines(&self.id);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0]["protocol"], "kubernetes");
            assert_eq!(lines[0]["user"], "alice");
            assert_eq!(lines[0]["target"], "cluster");
            assert_eq!(lines[0]["stage"], stage);
            assert_eq!(lines[0]["required"], required.to_string());
        }

        /// What each of this session's recorded `data.ndjson` files holds so far.
        pub(crate) fn data(&self) -> Vec<String> {
            fn data_files(dir: &std::path::Path, out: &mut Vec<String>) {
                let Ok(entries) = std::fs::read_dir(dir) else {
                    return;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        data_files(&path, out);
                    } else if path.file_name().is_some_and(|n| n == "data.ndjson") {
                        out.push(std::fs::read_to_string(&path).unwrap_or_default());
                    }
                }
            }
            let mut data = Vec::new();
            data_files(&self.root, &mut data);
            data
        }

        /// Waits (bounded) until this session's recorded `data.ndjson` files contain
        /// `needle`; false if they never do.
        pub(crate) async fn recorded(&self, needle: &str) -> bool {
            for _ in 0..400 {
                if self.data().iter().any(|data| data.contains(needle)) {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            false
        }
    }
}
