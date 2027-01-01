use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use futures::stream::{FuturesOrdered, StreamExt};
use tracing::{Instrument, debug, info_span};
use warpgate_common::{TargetOptions, TargetSessionId, UserSessionId, WarpgateError};
use warpgate_core::recordings::{
    DesktopRecorder, DesktopRecordingMetadata, RecordingOwner, SessionRecordings,
};
use warpgate_core::{
    AdmittedTarget, DesktopClientHandles, DesktopConnectionError, DesktopEvent, Services,
    TargetAuthorization,
};
use warpgate_db_entities::Target::TargetKind;
use warpgate_web_clients_common::{
    ClientManager, SessionEnd, register_web_client_session, run_web_client_lifecycle,
};

use crate::dirty::DirtyTracker;
use crate::protocol::{ServerMessage, phase_for};
use crate::session::{DesktopBackend, WebDesktopSession};

const MAX_SESSIONS_PER_USER: usize = 50;

#[derive(Default)]
pub struct WebDesktopClientManager(ClientManager<WebDesktopSession>);

impl std::ops::Deref for WebDesktopClientManager {
    type Target = ClientManager<WebDesktopSession>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl WebDesktopClientManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn create_session(
        &self,
        services: &Services,
        opened_from: Option<UserSessionId>,
        authorization: TargetAuthorization,
        remote_address: Option<SocketAddr>,
        size: Option<(u16, u16)>,
    ) -> Result<UserSessionId, WarpgateError> {
        let user_id = authorization.user_info().id;
        let username = authorization.user_info().username.clone();
        let target_name = authorization.target().name.clone();
        let target_kind = TargetKind::from(&authorization.target().options);
        let protocol = match &authorization.target().options {
            TargetOptions::Vnc(_) => warpgate_protocol_vnc::PROTOCOL_NAME,
            TargetOptions::Rdp(_) => warpgate_protocol_rdp::PROTOCOL_NAME,
            _ => return Err(WarpgateError::InvalidTarget),
        };

        let end = SessionEnd::new(opened_from);
        let server_handle = register_web_client_session(
            services,
            opened_from,
            authorization.user_info().clone(),
            protocol,
            remote_address,
            &end,
        )
        .await?;
        let session_id = server_handle.lock().await.user_session_id();

        let session = Arc::new(WebDesktopSession::new(
            session_id,
            user_id,
            target_name.clone(),
            target_kind,
            server_handle,
            end,
        ));

        self.try_insert(session.clone(), MAX_SESSIONS_PER_USER)
            .await?;
        // Reaped unless a client attaches; attaching cancels the timer.
        session.start_disconnect_timer(self.0.clone()).await;

        tokio::spawn(
            run_session(
                session,
                authorization,
                remote_address,
                size,
                self.0.clone(),
                services.clone(),
            )
            .instrument(info_span!("web-desktop", session=%session_id)),
        );

        debug!(session=%session_id, user=%username, target=%target_name, "Web-desktop session created");

        Ok(session_id)
    }
}

async fn run_session(
    session: Arc<WebDesktopSession>,
    authorization: TargetAuthorization,
    remote_address: Option<SocketAddr>,
    size: Option<(u16, u16)>,
    registry: ClientManager<WebDesktopSession>,
    services: Services,
) {
    run_web_client_lifecycle(
        &session,
        registry,
        &services,
        authorization,
        remote_address,
        |admitted| async {
            let (handles, recorder, encode_jpeg) = connect(&session, &services, admitted, size)
                .await
                .map_err(|e| Arc::new(DesktopConnectionError::from(e)))?;
            relay_events(&session, handles, recorder, encode_jpeg).await
        },
    )
    .await;
}

/// Whether a backend's raw tiles are re-encoded as JPEG before they reach the browser.
///
/// Both backends hand us decoded BGRA: the RDP helper only ever emits raw, and the VNC
/// client decodes every Tight/ZRLE rect it receives, so a lossless rect (text, UI)
/// arrives as raw pixels at 4 bytes each. Shipping those to the browser as-is cost
/// 6.4 MB per full 1600x1000 frame, about 20x what Xvnc sent. The JPEG path stays
/// sharp: a region is re-sent losslessly once it settles ([`DirtyTracker`]).
const fn encodes_jpeg(kind: TargetKind) -> bool {
    matches!(kind, TargetKind::Vnc | TargetKind::Rdp)
}

/// Start recording, then connect.
async fn connect(
    session: &WebDesktopSession,
    services: &Services,
    admitted: AdmittedTarget,
    size: Option<(u16, u16)>,
) -> Result<(DesktopClientHandles, Option<Arc<DesktopRecorder>>, bool), WarpgateError> {
    let target_session_id = admitted.id();
    let kind = *session.target_kind();
    if !matches!(kind, TargetKind::Vnc | TargetKind::Rdp) {
        return Err(WarpgateError::InvalidTarget);
    }
    let owner = RecordingOwner {
        protocol: "web-desktop",
        user: admitted.user_info().username.clone(),
        target: admitted.target().name.clone(),
    };
    let (handles, recorder) = record_then_dial(
        &services.recordings,
        &owner,
        &target_session_id,
        || match kind {
            TargetKind::Vnc => Ok(warpgate_protocol_vnc::connect(
                &admitted.narrow()?,
                services.secret_backends.clone(),
            )),
            // Connect at the viewer's measured size when known, so the desktop fits the
            // browser from the first frame; the DVC resize path handles later changes.
            _ => Ok(warpgate_protocol_rdp::connect(
                admitted.narrow()?,
                size.unwrap_or(warpgate_protocol_rdp::DEFAULT_SIZE),
                services.secret_backends.clone(),
            )),
        },
    )
    .await?;

    session.bind_backend(DesktopBackend {
        input_tx: handles.input_tx.clone(),
        recorder: recorder.clone(),
    });
    Ok((handles, recorder, encodes_jpeg(kind)))
}

/// Start a desktop recording (no-op if recording is disabled in config), then `dial` the
/// backend with its stored credentials. A recording that fails to start while unrecorded
/// sessions are refused ends here, before the backend is dialled. The recorder is shared
/// (Arc) between the session — which records viewer input — and the event loop, which
/// records framebuffer updates; the recording finalises when both drop.
async fn record_then_dial(
    recordings: &SessionRecordings,
    owner: &RecordingOwner,
    target_session_id: &TargetSessionId,
    dial: impl FnOnce() -> Result<DesktopClientHandles, WarpgateError>,
) -> Result<(DesktopClientHandles, Option<Arc<DesktopRecorder>>), WarpgateError> {
    let started = recordings
        .start_for::<DesktopRecorder, _>(
            owner,
            target_session_id,
            DesktopRecordingMetadata::Desktop,
        )
        .await;
    dial_recorded(recordings, started, dial).await
}

/// [`record_then_dial`] once the recording has started (or failed to, logged by
/// `start_for`). When unrecorded sessions are refused, the recording's first write
/// is waited for, so a recording that cannot be written (a full disk) ends the
/// session before the backend is dialled; that failure is logged by the recorder.
async fn dial_recorded(
    recordings: &SessionRecordings,
    started: warpgate_core::recordings::Result<Option<DesktopRecorder>>,
    dial: impl FnOnce() -> Result<DesktopClientHandles, WarpgateError>,
) -> Result<(DesktopClientHandles, Option<Arc<DesktopRecorder>>), WarpgateError> {
    let required = recordings.refuses_unrecorded_sessions();
    let recorder = match started {
        Ok(Some(recorder)) if required => {
            if let Err(error) = recorder.write_header().await {
                recorder.write_failed(&error);
                return Err(WarpgateError::SessionNotRecorded);
            }
            Some(recorder)
        }
        Ok(recorder) => recorder,
        Err(_) if required => return Err(WarpgateError::SessionNotRecorded),
        Err(_) => None,
    };
    let handles = dial()?;
    if let Some(recorder) = &recorder {
        recorder.track_logon_state(handles.logon_state.clone());
    }
    Ok((handles, recorder.map(Arc::new)))
}

/// Whether `error` is a failed recording write that ends the session
/// ([`WarpgateError::SessionRecordingFailed`]).
const fn is_recording_failure(error: &DesktopConnectionError) -> bool {
    matches!(
        error,
        DesktopConnectionError::Warpgate(WarpgateError::SessionRecordingFailed)
    )
}

/// Record an event of the backend, composite it, then send it. `raw` carries a re-encoded
/// tile's original pixels, so that neither the recorder nor the session's surface needs a
/// decode.
///
/// The surface changes only once the event is recorded, so a viewer attaching later is not
/// handed content the recording lacks; and before the event is sent, so that viewer does
/// not miss it either.
async fn emit(
    session: &WebDesktopSession,
    recorder: Option<&DesktopRecorder>,
    event: DesktopEvent,
    raw: Option<&Bytes>,
) -> Result<(), Arc<DesktopConnectionError>> {
    record(recorder, &event, raw).await?;
    session.composite(&event, raw).await;
    send(session, event).await
}

/// Record an event. A failed write is reported once by the recorder; it is an error,
/// [`WarpgateError::SessionRecordingFailed`], only when unrecorded sessions are refused.
/// Otherwise the session goes on without its recording.
async fn record(
    recorder: Option<&DesktopRecorder>,
    event: &DesktopEvent,
    raw: Option<&Bytes>,
) -> Result<(), Arc<DesktopConnectionError>> {
    if let Some(recorder) = recorder {
        let result = match (event, raw) {
            (DesktopEvent::JpegImage { rect, data }, Some(raw)) => {
                recorder.write_jpeg_with_raw(*rect, data, raw).await
            }
            _ => recorder.write_event(event).await,
        };
        if let Err(error) = result
            && recorder.write_failed(&error)
        {
            return Err(Arc::new(DesktopConnectionError::Warpgate(
                WarpgateError::SessionRecordingFailed,
            )));
        }
    }
    Ok(())
}

/// Send an event to the viewer. A backend state change becomes a session phase; an error
/// is returned so the session can end with it.
async fn send(
    session: &WebDesktopSession,
    event: DesktopEvent,
) -> Result<(), Arc<DesktopConnectionError>> {
    match event {
        DesktopEvent::State(state) => {
            if let Some(phase) = phase_for(state) {
                session.set_phase(phase).await;
            }
            Ok(())
        }
        DesktopEvent::Error(error) => Err(error),
        event => {
            if let Some(msg) = ServerMessage::from_event(event) {
                session.push(msg).await;
            }
            Ok(())
        }
    }
}

/// How many events may sit between receipt and emission. Tiles inside this window JPEG-
/// encode concurrently on the blocking pool while emission stays in arrival order; past
/// it, receiving pauses so a slow encoder or recorder backpressures the backend.
const MAX_PIPELINED_EVENTS: usize = 8;

/// An event ready to emit, with the original pixels of a re-encoded tile (see [`emit`]).
type PreparedEvent = (DesktopEvent, Option<Bytes>);

fn prepare(
    event: DesktopEvent,
    encode_jpeg: bool,
) -> Pin<Box<dyn Future<Output = PreparedEvent> + Send>> {
    if encode_jpeg {
        Box::pin(crate::jpeg::encode_raw_images(event))
    } else {
        Box::pin(std::future::ready((event, None)))
    }
}

async fn relay_events(
    session: &WebDesktopSession,
    handles: DesktopClientHandles,
    recorder: Option<Arc<DesktopRecorder>>,
    encode_jpeg: bool,
) -> Result<(), Arc<DesktopConnectionError>> {
    let DesktopClientHandles {
        mut event_rx,
        abort_tx,
        ..
    } = handles;
    session.forward_cancellation(abort_tx);
    // Only the JPEG path loses detail, so only it has anything to refine.
    let mut dirty = DirtyTracker::new();
    // Events between receipt and emission. JPEG-encoded concurrently, emitted strictly in
    // arrival order.
    let mut pipeline: FuturesOrdered<_> = FuturesOrdered::new();
    let mut backend_done = false;
    let mut final_result: Result<(), Arc<DesktopConnectionError>> = Ok(());
    loop {
        if backend_done && pipeline.is_empty() {
            break;
        }
        // No pending regions means nothing to wake up for; park on the far future
        // rather than spinning, and let an incoming event arm the timer.
        let next_due = dirty.next_due();
        let refine = async {
            match next_due {
                Some(due) => tokio::time::sleep_until(due.into()).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            event = event_rx.recv(), if !backend_done && pipeline.len() < MAX_PIPELINED_EVENTS => {
                let Some(event) = event else {
                    backend_done = true;
                    continue;
                };
                // Ahead of the recorder, so recordings shrink along with the wire.
                pipeline.push_back(prepare(event, encode_jpeg));
            }
            Some((event, raw)) = pipeline.next(), if !pipeline.is_empty() => {
                match &event {
                    DesktopEvent::Resize { width, height } => {
                        dirty.resize(*width, *height);
                    }
                    DesktopEvent::JpegImage { rect, .. } if encode_jpeg => {
                        dirty.touch(*rect, Instant::now());
                    }
                    _ => {}
                }
                match emit(session, recorder.as_deref(), event, raw.as_ref()).await {
                    // Ends the session: nothing more reaches the viewer unrecorded.
                    Err(err) if is_recording_failure(&err) => return Err(err),
                    Err(err) => final_result = Err(err),
                    Ok(()) => (),
                }
            }
            // Gated on an empty pipeline: a tile still awaiting emission may be about to
            // repaint the region, and the refinement would be wasted.
            () = refine, if pipeline.is_empty() => {
                for rect in dirty.take_settled(Instant::now()) {
                    // Recorded like the live stream, so a recording plays back at the same
                    // progressive quality the viewer saw. Not composited: these are the
                    // surface's own pixels.
                    // `None`: the region left the surface (resize) or failed to encode.
                    if let Some(event) = session.refinement(rect).await {
                        debug!(?rect, "Refining settled region");
                        record(recorder.as_deref(), &event, None).await?;
                        send(session, event).await?;
                    } else {
                        debug!(?rect, "Settled region no longer refinable");
                    }
                }
            }
        }
    }
    // Backend ended; dropping `recorder` here finalises the recording.
    drop(recorder);
    final_result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A recording whose start fails for real: recordings on, `--recordings-keep-group-read`
    /// with files secured, and the session's directory under the recordings root a
    /// symlink, which the start refuses to follow.
    mod unrecorded {
        use std::sync::atomic::{AtomicBool, Ordering};

        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, Database, IntoActiveModel};
        use uuid::Uuid;
        use warpgate_common::{GlobalParams, NodeId};
        use warpgate_db_entities::Parameters::{
            self, ConfigMigrationValues, RecordingsDiskConfig, RecordingsStorageConfig,
            set_config_migration_values,
        };
        use warpgate_db_migrations::migrate_database;

        use super::*;

        async fn failing_recordings(
            dir: &std::path::Path,
            id: &TargetSessionId,
            refuse: bool,
        ) -> SessionRecordings {
            set_config_migration_values(ConfigMigrationValues::default());
            let db = Database::connect("sqlite::memory:").await.unwrap();
            migrate_database(&db).await.unwrap();
            let root = dir.join("recordings");
            std::fs::create_dir_all(&root).unwrap();
            std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
            std::os::unix::fs::symlink(dir.join("elsewhere"), root.join(id.to_string())).unwrap();
            let mut parameters = Parameters::Entity::get(&db)
                .await
                .unwrap()
                .into_active_model();
            parameters.recordings_enable = Set(true);
            parameters.recordings_storage = Set(serde_json::to_string(
                &RecordingsStorageConfig::Disk(RecordingsDiskConfig {
                    path: "recordings".into(),
                }),
            )
            .unwrap());
            parameters.update(&db).await.unwrap();
            let params = GlobalParams::new(dir.join("warpgate.yaml"), true)
                .unwrap()
                .with_recordings_keep_group_read(true)
                .with_refuse_unrecorded_sessions(refuse);
            SessionRecordings::new(db, &params, NodeId(Uuid::from_u128(1)))
        }

        /// Whether the backend was dialled, and the outcome.
        async fn dial_with_failing_recording(refuse: bool) -> (bool, Result<(), WarpgateError>) {
            let dir = tempfile::tempdir().unwrap();
            let id = TargetSessionId(Uuid::new_v4());
            let recordings = failing_recordings(dir.path(), &id, refuse).await;
            let dialled = AtomicBool::new(false);
            let owner = RecordingOwner {
                protocol: "web-desktop",
                user: "alice".into(),
                target: "desktop".into(),
            };
            let result = record_then_dial(&recordings, &owner, &id, || {
                dialled.store(true, Ordering::SeqCst);
                // The dial's own outcome does not matter here.
                Err(WarpgateError::InvalidTarget)
            })
            .await
            .map(|_| ());
            (dialled.load(Ordering::SeqCst), result)
        }

        #[tokio::test]
        async fn a_refused_desktop_session_never_dials_the_backend() {
            let (dialled, result) = dial_with_failing_recording(true).await;
            assert!(
                !dialled,
                "the backend was dialled with its stored credentials"
            );
            assert!(matches!(result, Err(WarpgateError::SessionNotRecorded)));
        }

        #[tokio::test]
        async fn with_refusal_off_the_desktop_session_dials_unrecorded() {
            let (dialled, result) = dial_with_failing_recording(false).await;
            assert!(dialled);
            assert!(matches!(result, Err(WarpgateError::InvalidTarget)));
        }
    }

    /// A recording whose files cannot be written (a full disk). Required: the
    /// session is refused before the backend is dialled; otherwise it dials.
    #[cfg(target_os = "linux")]
    mod unwritable {
        use std::sync::atomic::{AtomicBool, Ordering};

        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, Database, IntoActiveModel};
        use uuid::Uuid;
        use warpgate_common::{GlobalParams, NodeId, TargetId};
        use warpgate_core::recordings::test_support;
        use warpgate_db_entities::Parameters::{
            self, ConfigMigrationValues, RecordingsDiskConfig, RecordingsStorageConfig,
            set_config_migration_values,
        };
        use warpgate_db_migrations::migrate_database;

        use super::*;

        #[tokio::test]
        async fn a_desktop_recording_that_cannot_be_written_follows_the_setting_at_start() {
            for required in [true, false] {
                test_support::log_events();
                let dir = tempfile::tempdir().unwrap();
                set_config_migration_values(ConfigMigrationValues::default());
                let db = Database::connect("sqlite::memory:").await.unwrap();
                migrate_database(&db).await.unwrap();
                let mut parameters = Parameters::Entity::get(&db)
                    .await
                    .unwrap()
                    .into_active_model();
                parameters.recordings_enable = Set(true);
                parameters.recordings_storage = Set(serde_json::to_string(
                    &RecordingsStorageConfig::Disk(RecordingsDiskConfig {
                        path: "recordings".into(),
                    }),
                )
                .unwrap());
                parameters.update(&db).await.unwrap();
                let id = TargetSessionId(Uuid::new_v4());
                warpgate_db_entities::TargetSession::ActiveModel {
                    id: Set(id),
                    user_session_id: Set(warpgate_common::UserSessionId(Uuid::new_v4())),
                    target_snapshot: Set("{}".into()),
                    target_id: Set(TargetId(Uuid::new_v4())),
                    started: Set(time::OffsetDateTime::now_utc()),
                    ..Default::default()
                }
                .insert(&db)
                .await
                .unwrap();
                let params = GlobalParams::new(dir.path().join("warpgate.yaml"), false)
                    .unwrap()
                    .with_refuse_unrecorded_sessions(required);
                let recordings = SessionRecordings::new(db, &params, NodeId(Uuid::from_u128(1)));
                let owner = RecordingOwner {
                    protocol: "web-desktop",
                    user: "alice".into(),
                    target: "desktop".into(),
                };
                let started = recordings
                    .start_for::<DesktopRecorder, _>(&owner, &id, DesktopRecordingMetadata::Desktop)
                    .await;
                assert!(
                    test_support::fail_open_recording_files(&dir.path().join("recordings")) >= 2
                );
                let dialled = AtomicBool::new(false);
                let result = dial_recorded(&recordings, started, || {
                    dialled.store(true, Ordering::SeqCst);
                    Err(WarpgateError::InvalidTarget)
                })
                .await
                .map(|_| ());
                if required {
                    assert!(!dialled.load(Ordering::SeqCst), "the backend was dialled");
                    assert!(matches!(result, Err(WarpgateError::SessionNotRecorded)));
                    let lines = test_support::failed_recording_lines(&id);
                    assert_eq!(lines.len(), 1, "{lines:?}");
                    assert_eq!(lines[0]["protocol"], "web-desktop");
                    assert_eq!(lines[0]["stage"], "write");
                } else {
                    assert!(dialled.load(Ordering::SeqCst));
                    assert!(matches!(result, Err(WarpgateError::InvalidTarget)));
                }
            }
        }
    }

    /// A recording that fails mid-session, as a full disk would, on the event path to
    /// the viewer.
    #[cfg(target_os = "linux")]
    mod failing_mid_session {
        use std::cell::RefCell;
        use std::sync::atomic::{AtomicU16, Ordering};
        use std::time::Duration;

        use warpgate_core::{DesktopRect, Framebuffer, LogonState};

        use super::*;
        use crate::session::tests::desktop_failing_mid_session;

        /// An event the recorder writes at once, told apart by its width.
        const fn resize(n: u16) -> DesktopEvent {
            DesktopEvent::Resize {
                width: n,
                height: 1,
            }
        }

        /// The widths of the resizes the viewer was sent since the last call, in order.
        /// A resize replaces an earlier one that is still waiting for the viewer, so a
        /// test that wants every one asks after each event.
        async fn sent(session: &WebDesktopSession) -> Vec<u16> {
            session
                .drain_buffer()
                .await
                .into_iter()
                .filter_map(|m| match m {
                    ServerMessage::Resize { width, .. } => Some(width),
                    _ => None,
                })
                .collect()
        }

        /// Required: `emit` returns `SessionRecordingFailed` for the event whose write
        /// failed, and that event is not sent to the viewer. Otherwise every event is
        /// sent and the failure is only logged.
        #[tokio::test]
        async fn an_event_whose_recording_fails_follows_the_setting() {
            for required in [true, false] {
                let h = desktop_failing_mid_session(required).await;
                let mut emitted = 0;
                let mut received = Vec::new();
                for n in 1..=1000 {
                    let result = emit(&h.session, Some(&h.recorder), resize(n), None).await;
                    received.extend(sent(&h.session).await);
                    match result {
                        Ok(()) => emitted = n,
                        Err(error) if is_recording_failure(&error) => {
                            assert!(required, "failed with the setting off");
                            break;
                        }
                        Err(error) => panic!("{error}"),
                    }
                    if !required && h.failures() > 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert!(h.failures() > 0, "the recording never failed");
                assert_eq!(
                    received,
                    (1..=emitted).collect::<Vec<_>>(),
                    "only the events before the failed write were sent"
                );
                if !required {
                    for n in 2000..2003 {
                        emit(&h.session, Some(&h.recorder), resize(n), None)
                            .await
                            .unwrap();
                        assert_eq!(sent(&h.session).await, vec![n]);
                    }
                }
                h.assert_one_failure_line(required);
            }
        }

        /// Required: the relay ends with `SessionRecordingFailed` while the backend is
        /// still sending, and the viewer is sent nothing after the event whose write
        /// failed.
        #[tokio::test]
        async fn the_relay_ends_with_the_session_recording_failed_when_required() {
            let h = desktop_failing_mid_session(true).await;
            let (event_tx, event_rx) = tokio::sync::mpsc::channel(1);
            let (input_tx, _inputs) = tokio::sync::mpsc::channel(1);
            let (abort_tx, _abort) = tokio::sync::mpsc::unbounded_channel();
            let handles = DesktopClientHandles {
                event_rx,
                input_tx,
                abort_tx,
                logon_state: LogonState::logged_on(),
            };
            let fed = AtomicU16::new(0);
            let received = RefCell::new(Vec::new());
            let feed = async {
                for n in 1..=1000 {
                    if event_tx.send(resize(n)).await.is_err() {
                        return;
                    }
                    fed.store(n, Ordering::SeqCst);
                    // The next one only once the viewer has this one: the event whose
                    // write failed never arrives, and the relay's end stops the wait.
                    while received.borrow().last() != Some(&n) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let new = sent(&h.session).await;
                        received.borrow_mut().extend(new);
                    }
                }
                std::future::pending::<()>().await;
            };
            let relay = relay_events(&h.session, handles, Some(h.recorder.clone()), false);
            let result = tokio::select! {
                result = relay => result,
                () = feed => unreachable!(),
            };
            assert!(
                matches!(&result, Err(error) if is_recording_failure(error)),
                "{result:?}"
            );
            let mut received = received.into_inner();
            received.extend(sent(&h.session).await);
            assert_eq!(
                received,
                (1..fed.load(Ordering::SeqCst)).collect::<Vec<_>>(),
                "every event but the last one fed was sent"
            );
            h.assert_one_failure_line(true);
        }

        const SIDE: u16 = 64;

        /// A tile told apart by `n`, with edges that JPEG does not keep exactly.
        fn tile(n: u8) -> DesktopEvent {
            DesktopEvent::RawImage {
                rect: DesktopRect {
                    x: 0,
                    y: 0,
                    width: SIDE,
                    height: SIDE,
                },
                data: [n, 0, 255, 255, 0, 255, n, 255]
                    .repeat(usize::from(SIDE) * usize::from(SIDE) / 2)
                    .into(),
            }
        }

        /// The first picture of a viewer that attaches after a recording failed has what
        /// the earlier viewers were sent, to the pixel: not the event that ended the
        /// session, but, where the session goes on, all of it, as without a recording.
        #[tokio::test]
        async fn the_first_picture_is_what_was_sent() {
            for (recorded, required) in [(true, true), (true, false), (false, true)] {
                let h = desktop_failing_mid_session(required).await;
                let (event_tx, event_rx) = tokio::sync::mpsc::channel(1);
                let (input_tx, _inputs) = tokio::sync::mpsc::channel(1);
                let (abort_tx, _abort) = tokio::sync::mpsc::unbounded_channel();
                let handles = DesktopClientHandles {
                    event_rx,
                    input_tx,
                    abort_tx,
                    logon_state: LogonState::logged_on(),
                };
                let sent = RefCell::new(Framebuffer::default());
                let feed = async {
                    let size = DesktopEvent::Resize {
                        width: SIDE,
                        height: SIDE,
                    };
                    let mut after_failure = 0;
                    for event in std::iter::once(size).chain((1..=250).map(tile)) {
                        if event_tx.send(event.clone()).await.is_err() {
                            return;
                        }
                        // Never for the event that ends the session.
                        while h.session.drain_buffer().await.is_empty() {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        sent.borrow_mut().apply(&event);
                        after_failure += u8::from(!recorded || h.failures() > 0);
                        if after_failure == 3 && !(recorded && required) {
                            break;
                        }
                    }
                    drop(event_tx);
                };
                let recorder = recorded.then(|| h.recorder.clone());
                let relay = relay_events(&h.session, handles, recorder, true);
                let mut feed = std::pin::pin!(feed);
                let mut relay = std::pin::pin!(relay);
                let result = tokio::select! {
                    result = &mut relay => result,
                    () = &mut feed => relay.await,
                };
                let ended = matches!(&result, Err(error) if is_recording_failure(error));
                assert_eq!(ended, recorded && required, "{result:?}");
                assert_eq!(h.failures() > 0, recorded);
                h.session.drain_buffer().await;
                h.session.push_keyframe().await;
                let picture = match h.session.drain_buffer().await.pop() {
                    Some(ServerMessage::Keyframe { data, .. }) => Some(data.to_vec()),
                    _ => None,
                };
                let expected = sent.borrow().snapshot_png().map(|(_, _, png)| png);
                assert!(
                    picture == expected,
                    "recorded {recorded}, required {required}: another picture than was sent"
                );
            }
        }
    }

    #[test]
    fn vnc_tiles_are_jpeg_encoded_like_rdp() {
        // VNC once shipped its decoded rects raw: ~100 MB on the websocket for 4.9 MiB
        // from Xvnc.
        assert!(encodes_jpeg(TargetKind::Vnc));
        assert!(encodes_jpeg(TargetKind::Rdp));
    }
}
