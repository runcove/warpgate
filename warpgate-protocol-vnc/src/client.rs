use std::sync::Arc;

use bytes::Bytes;
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Receiver, channel, unbounded_channel};
use tracing::{Instrument, error, info_span, warn};
use vnc::{
    ClientKeyEvent, PixelFormat, VncClient, VncConnector, VncEncoding, VncError, VncEvent, X11Event,
};
use warpgate_common::{SecretResolver, TargetVncOptions, VncTargetAuth};
use warpgate_core::{
    AdmittedTarget, DESKTOP_CONNECT_TIMEOUT, DESKTOP_EVENT_CAPACITY, DESKTOP_HANDSHAKE_TIMEOUT,
    DESKTOP_INPUT_CHANNEL_CAPACITY, DesktopClientHandles, DesktopConnectionError, DesktopEvent,
    DesktopEventSender, DesktopInput, DesktopRect, DesktopState, LogonState, check_desktop_size,
    until_aborted, within_deadline,
};

const fn rect_from(r: vnc::Rect) -> DesktopRect {
    DesktopRect {
        x: r.x,
        y: r.y,
        width: r.width,
        height: r.height,
    }
}

/// Map one desktop input to the VNC events it produces. Most inputs map to a single
/// event; a wheel scroll maps to a press+release of the relevant RFB scroll button
/// (4-7), repeated per notch.
fn map_input(input: DesktopInput) -> Vec<X11Event> {
    match input {
        DesktopInput::Pointer { x, y, buttons } => {
            vec![X11Event::PointerEvent((x, y, buttons).into())]
        }
        // RFB has no scancode input, so a viewer that only reports key positions
        // (a native RDP viewer) has nothing a VNC target can use.
        DesktopInput::Key { keysym, down, .. } => keysym
            .map(|keycode| X11Event::KeyEvent(ClientKeyEvent { keycode, down }))
            .into_iter()
            .collect(),
        DesktopInput::Wheel {
            x,
            y,
            vertical,
            delta,
        } => {
            // RFB scroll buttons: 4=up (0x08), 5=down (0x10), 6=left (0x20), 7=right (0x40).
            let button: u8 = match (vertical, delta >= 0) {
                (true, true) => 0x08,
                (true, false) => 0x10,
                (false, true) => 0x40,
                (false, false) => 0x20,
            };
            let count = (delta.unsigned_abs() as usize).clamp(1, 10);
            let mut events = Vec::with_capacity(count * 2);
            for _ in 0..count {
                events.push(X11Event::PointerEvent((x, y, button).into()));
                events.push(X11Event::PointerEvent((x, y, 0).into()));
            }
            events
        }
        DesktopInput::Clipboard(text) => vec![X11Event::CopyText(Bytes::from_owner(text))],
        DesktopInput::Refresh => vec![X11Event::FullRefresh],
        // Dynamic resize toward a VNC target is not supported.
        DesktopInput::Resize { .. } => vec![],
    }
}

/// Encodings for the in-browser path. Tight (including its JPEG sub-encoding) and
/// the cursor pseudo-encoding are decoded and rendered by the browser canvas.
const BROWSER_ENCODINGS: &[VncEncoding] = &[
    VncEncoding::Tight,
    VncEncoding::Zrle,
    VncEncoding::CopyRect,
    VncEncoding::Raw,
    VncEncoding::CursorPseudo,
    VncEncoding::DesktopSizePseudo,
];

/// Encodings for the native decode-and-re-encode proxy (the single path every native
/// VNC session takes, recorded or not). Tight is included so the backend can compress
/// with its JPEG sub-encoding (bandwidth-efficient over the target link); we decode the
/// JPEG and re-encode toward the viewer. CopyRect is omitted so re-encoding needs no
/// server-side framebuffer, and the cursor pseudo-encoding is omitted so the backend
/// bakes the cursor into the framebuffer. What remains decodes to `RawImage`/`JpegImage`/
/// `Resize` events that re-encode to the viewer as RFB Raw rectangles.
const PROXY_ENCODINGS: &[VncEncoding] = &[
    VncEncoding::Tight,
    VncEncoding::Zrle,
    VncEncoding::Raw,
    VncEncoding::DesktopSizePseudo,
];

/// Connect to a VNC target and spawn a task that proxies it as normalised
/// [`DesktopEvent`]/[`DesktopInput`] streams.
pub fn connect(
    admitted: &AdmittedTarget<TargetVncOptions>,
    secrets: Arc<dyn SecretResolver>,
) -> DesktopClientHandles {
    spawn_client(
        admitted.specific_target().options().clone(),
        BROWSER_ENCODINGS,
        secrets,
    )
}

/// Like [`connect`], but negotiates the encodings ([`PROXY_ENCODINGS`]) used by the
/// native VNC proxy's single decode-and-re-encode path, where every backend update is
/// decoded (Tight/JPEG included) and re-encoded through a minimal RFB server encoder
/// toward the viewer, and optionally recorded.
pub fn connect_for_proxy(
    admitted: &AdmittedTarget<TargetVncOptions>,
    secrets: Arc<dyn SecretResolver>,
) -> DesktopClientHandles {
    spawn_client(
        admitted.specific_target().options().clone(),
        PROXY_ENCODINGS,
        secrets,
    )
}

fn spawn_client(
    options: TargetVncOptions,
    encodings: &'static [VncEncoding],
    secrets: Arc<dyn SecretResolver>,
) -> DesktopClientHandles {
    let (event_tx, event_rx) = DesktopEventSender::channel(DESKTOP_EVENT_CAPACITY);
    let (input_tx, input_rx) = channel::<DesktopInput>(DESKTOP_INPUT_CHANNEL_CAPACITY);
    let (abort_tx, mut abort_rx) = unbounded_channel::<()>();

    let span = info_span!("VNC-client", host = %options.host, port = options.port);
    tokio::spawn(
        async move {
            let session = run(options, encodings, event_tx.clone(), input_rx, secrets);
            if let Err(error) = until_aborted(&mut abort_rx, session).await {
                let error = Arc::new(error);
                let _ = event_tx.send(DesktopEvent::Error(error.clone())).await;
                error!(
                    "VNC backend client failed: {:#}",
                    anyhow::Error::from(error)
                );
            }
            let _ = event_tx
                .send(DesktopEvent::State(DesktopState::Disconnected))
                .await;
        }
        .instrument(span),
    );

    DesktopClientHandles {
        event_rx,
        input_tx,
        abort_tx,
        // placeholder
        logon_state: LogonState::logged_on(),
    }
}

async fn run(
    options: TargetVncOptions,
    encodings: &'static [VncEncoding],
    event_tx: DesktopEventSender,
    mut input_rx: Receiver<DesktopInput>,
    secrets: Arc<dyn SecretResolver>,
) -> Result<(), DesktopConnectionError> {
    event_tx
        .send(DesktopEvent::State(DesktopState::Connecting))
        .await
        .ok();

    let stream = within_deadline(DESKTOP_CONNECT_TIMEOUT, async {
        TcpStream::connect((options.host.clone(), options.port))
            .await
            .map_err(DesktopConnectionError::Io)
    })
    .await?;

    let password = match &options.auth {
        VncTargetAuth::Password(auth) => auth
            .password
            .resolve(&*secrets)
            .await?
            .expose_secret()
            .clone(),
        VncTargetAuth::None(_) => String::new(),
    };

    let mut connector =
        VncConnector::new(stream).set_auth_method(async move { Ok::<_, vnc::VncError>(password) });
    for encoding in encodings {
        connector = connector.add_encoding(*encoding);
    }
    let client = within_deadline(DESKTOP_HANDSHAKE_TIMEOUT, async {
        connector
            .allow_shared(true)
            .set_pixel_format(PixelFormat::bgra())
            .build()
            .map_err(vnc_error)?
            .try_start()
            .await
            .map_err(vnc_error)?
            .finish()
            .map_err(vnc_error)
    })
    .await?;

    event_tx
        .send(DesktopEvent::State(DesktopState::Connected))
        .await
        .ok();

    let result = pump(&client, &event_tx, &mut input_rx).await;
    client.close().await.ok();
    result
}

async fn pump(
    client: &VncClient,
    event_tx: &DesktopEventSender,
    input_rx: &mut Receiver<DesktopInput>,
) -> Result<(), DesktopConnectionError> {
    // Awaiting the send inline would stall input while the viewer is slow. The decoder
    // is not read while an event waits here, so backpressure still reaches the target
    let mut outgoing: Option<DesktopEvent> = None;
    // The desktop size the target last announced. It is (0, 0) until the first
    // `SetResolution`, so nothing is accepted before the target has said how big it is.
    let mut screen = (0u16, 0u16);

    loop {
        tokio::select! {
            sent = event_tx.send_pending(&mut outgoing), if outgoing.is_some() => {
                if sent.is_err() {
                    break;
                }
            }
            event = client.recv_event(), if outgoing.is_none() => {
                let event = match event {
                    Ok(event) => event,
                    Err(error) => {
                        warn!(%error, "VNC poll error");
                        break;
                    }
                };
                // RFB flow control: the target sends one update per request
                if matches!(event, VncEvent::FramebufferUpdateEnd) {
                    client.input(X11Event::Refresh).await.ok();
                }
                outgoing = checked_event(event, &mut screen)?;
                if let Some(DesktopEvent::Resize { width, height }) = outgoing {
                    check_desktop_size(width, height)?;
                }
            }
            input = input_rx.recv() => {
                let Some(input) = input else { break };
                for event in map_input(input) {
                    if let Err(error) = client.input(event).await {
                        warn!(%error, "VNC input error");
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}

fn vnc_error(error: VncError) -> DesktopConnectionError {
    match error {
        VncError::WrongPassword | VncError::NoPassword => {
            DesktopConnectionError::TargetRejectedCredentials(error.into())
        }
        VncError::IoError(error) => DesktopConnectionError::Io(error),
        error => DesktopConnectionError::Handshake(error.into()),
    }
}

/// Whether `rect` lies wholly inside a `screen`-sized desktop. An edge sum that
/// overflows `u16` does not fit.
const fn rect_fits(rect: vnc::Rect, screen: (u16, u16)) -> bool {
    matches!(
        (
            rect.x.checked_add(rect.width),
            rect.y.checked_add(rect.height),
        ),
        (Some(right), Some(bottom)) if right <= screen.0 && bottom <= screen.1
    )
}

const fn require_fit(rect: vnc::Rect, screen: (u16, u16)) -> Result<(), DesktopConnectionError> {
    if rect_fits(rect, screen) {
        return Ok(());
    }
    Err(DesktopConnectionError::RectOutsideDesktop {
        x: rect.x,
        y: rect.y,
        width: rect.width,
        height: rect.height,
        desktop_width: screen.0,
        desktop_height: screen.1,
    })
}

/// Map one backend event, first refusing any image or copy rectangle that does not fit the
/// desktop the target announced, so that a rectangle's declared size never reaches a
/// decoder or the viewer. `screen` follows the target's resolution changes. The cursor
/// image is not placed on the desktop (its x/y are the hotspot), so it is not checked.
fn checked_event(
    event: VncEvent,
    screen: &mut (u16, u16),
) -> Result<Option<DesktopEvent>, DesktopConnectionError> {
    match &event {
        VncEvent::SetResolution(resolution) => *screen = (resolution.width, resolution.height),
        VncEvent::RawImage(rect, _) | VncEvent::JpegImage(rect, _) => {
            require_fit(*rect, *screen)?;
        }
        VncEvent::Copy(dst, src) => {
            require_fit(*dst, *screen)?;
            require_fit(*src, *screen)?;
        }
        _ => {}
    }
    Ok(map_event(event))
}

fn map_event(event: VncEvent) -> Option<DesktopEvent> {
    Some(match event {
        VncEvent::SetResolution(screen) => DesktopEvent::Resize {
            width: screen.width,
            height: screen.height,
        },
        VncEvent::RawImage(rect, data) => DesktopEvent::RawImage {
            rect: rect_from(rect),
            data: Bytes::from(data),
        },
        VncEvent::JpegImage(rect, data) => DesktopEvent::JpegImage {
            rect: rect_from(rect),
            data: Bytes::from(data),
        },
        VncEvent::Copy(dst, src) => DesktopEvent::CopyRect {
            dst: rect_from(dst),
            src_x: src.x,
            src_y: src.y,
        },
        VncEvent::SetCursor(rect, data) => DesktopEvent::Cursor {
            rect: rect_from(rect),
            data: Bytes::from(data),
        },
        VncEvent::Text(text) => DesktopEvent::Clipboard(text.into()),
        VncEvent::Bell => DesktopEvent::Bell,
        VncEvent::Error(message) => {
            error!(%message, "VNC backend reported an error");
            DesktopEvent::Error(Arc::new(DesktopConnectionError::Session(anyhow::anyhow!(
                message
            ))))
        }
        // Everything else (including the server's pixel-format echo — we fix our own)
        // is not surfaced.
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::future::BoxFuture;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
    use vnc::Rect;
    use warpgate_common::{Secret, SecretError, SecretRef, UserFacingReason};

    use super::*;

    const SCREEN: (u16, u16) = (640, 480);

    const fn rect(x: u16, y: u16, width: u16, height: u16) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    /// Rectangles that must be refused on a 640x480 desktop: too wide, too tall, past a
    /// corner, an edge sum that overflows `u16`, and a huge declared size.
    const OVERSIZED: [(u16, u16, u16, u16); 6] = [
        (600, 0, 41, 10),
        (0, 470, 10, 11),
        (639, 479, 2, 2),
        (65535, 0, 2, 1),
        (0, 65535, 1, 2),
        (0, 0, 16384, 16384),
    ];

    fn refused(event: VncEvent, screen: (u16, u16)) -> bool {
        let mut screen = screen;
        matches!(
            checked_event(event, &mut screen),
            Err(DesktopConnectionError::RectOutsideDesktop { .. })
        )
    }

    #[test]
    fn a_raw_rect_beyond_the_desktop_is_refused() {
        for (x, y, w, h) in OVERSIZED {
            assert!(
                refused(VncEvent::RawImage(rect(x, y, w, h), vec![0; 4]), SCREEN),
                "{x},{y} {w}x{h}"
            );
        }
    }

    #[test]
    fn a_raw_rect_that_fits_is_passed_on() {
        for (x, y, w, h) in [(0, 0, 640, 480), (600, 470, 40, 10), (640, 480, 0, 0)] {
            let mut screen = SCREEN;
            let mapped = checked_event(
                VncEvent::RawImage(rect(x, y, w, h), vec![0; 4]),
                &mut screen,
            );
            assert!(
                matches!(mapped, Ok(Some(DesktopEvent::RawImage { .. }))),
                "{x},{y} {w}x{h}: {mapped:?}"
            );
        }
    }

    #[test]
    fn a_jpeg_rect_beyond_the_desktop_is_refused() {
        for (x, y, w, h) in OVERSIZED {
            assert!(
                refused(
                    VncEvent::JpegImage(rect(x, y, w, h), vec![0xff, 0xd8]),
                    SCREEN
                ),
                "{x},{y} {w}x{h}"
            );
        }
    }

    #[test]
    fn a_jpeg_rect_that_fits_is_passed_on() {
        let mut screen = SCREEN;
        let mapped = checked_event(
            VncEvent::JpegImage(rect(100, 100, 540, 380), vec![0xff, 0xd8]),
            &mut screen,
        );
        assert!(
            matches!(mapped, Ok(Some(DesktopEvent::JpegImage { .. }))),
            "{mapped:?}"
        );
    }

    #[test]
    fn a_copy_rect_with_either_end_beyond_the_desktop_is_refused() {
        for (x, y, w, h) in OVERSIZED {
            // The destination does not fit.
            assert!(
                refused(VncEvent::Copy(rect(x, y, w, h), rect(0, 0, w, h)), SCREEN),
                "dst {x},{y} {w}x{h}"
            );
            // The source does not fit.
            assert!(
                refused(VncEvent::Copy(rect(0, 0, w, h), rect(x, y, w, h)), SCREEN),
                "src {x},{y} {w}x{h}"
            );
        }
        // A destination that fits with a source that is moved off the edge.
        assert!(refused(
            VncEvent::Copy(rect(0, 0, 100, 100), rect(600, 0, 100, 100)),
            SCREEN
        ));
    }

    #[test]
    fn a_copy_rect_that_fits_is_passed_on() {
        let mut screen = SCREEN;
        let mapped = checked_event(
            VncEvent::Copy(rect(0, 0, 100, 100), rect(540, 380, 100, 100)),
            &mut screen,
        );
        assert!(
            matches!(mapped, Ok(Some(DesktopEvent::CopyRect { .. }))),
            "{mapped:?}"
        );
    }

    #[test]
    fn nothing_is_accepted_before_the_target_announces_its_size() {
        assert!(refused(
            VncEvent::RawImage(rect(0, 0, 1, 1), vec![0; 4]),
            (0, 0)
        ));
    }

    #[test]
    fn the_desktop_follows_the_targets_resolution() {
        let mut screen = (0, 0);
        checked_event(VncEvent::SetResolution((800, 600).into()), &mut screen).unwrap();
        assert_eq!(screen, (800, 600));
        assert!(
            checked_event(
                VncEvent::RawImage(rect(700, 500, 100, 100), vec![]),
                &mut screen
            )
            .is_ok()
        );
        checked_event(VncEvent::SetResolution((320, 200).into()), &mut screen).unwrap();
        assert!(refused(
            VncEvent::RawImage(rect(700, 500, 100, 100), vec![]),
            screen
        ));
    }

    #[test]
    fn a_decoder_error_is_not_shown_verbatim() {
        let shown = match map_event(VncEvent::Error(
            "Connection reset by peer (os error 54)".into(),
        )) {
            Some(DesktopEvent::Error(error)) => error.user_facing_reason(),
            other => format!("{other:?}"),
        };
        assert_eq!(shown, "The target session failed");
    }

    const RECTS: u16 = 8;

    /// The handshake of a no-auth RFB 3.8 server with a desktop of `width`x`height`
    async fn serve_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        s: &mut S,
        width: u16,
        height: u16,
    ) {
        let mut buf = [0u8; 12];
        s.write_all(b"RFB 003.008\n").await.unwrap();
        s.read_exact(&mut buf[..12]).await.unwrap();
        s.write_all(&[1, 1]).await.unwrap();
        s.read_exact(&mut buf[..1]).await.unwrap();
        s.write_all(&[0; 4]).await.unwrap();
        s.read_exact(&mut buf[..1]).await.unwrap();
        // The size, a 16-byte pixel format the client overrides, empty name
        let mut init = [width.to_be_bytes(), height.to_be_bytes()].concat();
        init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
        init.extend([0; 4]);
        s.write_all(&init).await.unwrap();
    }

    /// Sends one update of `RECTS` raw rectangles and returns the (full, incremental)
    /// request counts seen before the first pointer event
    async fn fake_server(mut s: DuplexStream) -> (usize, usize) {
        serve_handshake(&mut s, 16, 16).await;

        let mut buf = [0u8; 64];
        let mut update = vec![0, 0];
        update.extend(RECTS.to_be_bytes());
        for _ in 0..RECTS {
            update.extend([0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4]);
        }
        s.write_all(&update).await.unwrap();

        let (mut full, mut incremental) = (0, 0);
        loop {
            match s.read_u8().await.unwrap() {
                0 => drop(s.read_exact(&mut buf[..19]).await.unwrap()),
                2 => {
                    s.read_u8().await.unwrap();
                    for _ in 0..s.read_u16().await.unwrap() {
                        s.read_u32().await.unwrap();
                    }
                }
                3 => {
                    s.read_exact(&mut buf[..9]).await.unwrap();
                    if buf[0] == 0 {
                        full += 1;
                    } else {
                        incremental += 1;
                    }
                }
                5 => return (full, incremental),
                // An unknown message type fails the count assertions
                _ => return (usize::MAX, usize::MAX),
            }
        }
    }

    async fn client(stream: DuplexStream, encoding: VncEncoding) -> VncClient {
        VncConnector::new(stream)
            .set_auth_method(async { Ok::<_, VncError>(String::new()) })
            .add_encoding(encoding)
            .set_pixel_format(PixelFormat::bgra())
            .build()
            .unwrap()
            .try_start()
            .await
            .unwrap()
            .finish()
            .unwrap()
    }

    /// (full, incremental) request counts from [`fake_server`]
    async fn request_counts(viewer_reads: bool) -> (usize, usize) {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(fake_server(theirs));

        let client = client(ours, VncEncoding::Raw).await;

        let (event_tx, mut event_rx) = DesktopEventSender::channel(1);
        let (input_tx, mut input_rx) = channel(1);
        let session = tokio::spawn(async move { pump(&client, &event_tx, &mut input_rx).await });
        let viewer = tokio::spawn(async move {
            if viewer_reads {
                while event_rx.recv().await.is_some() {}
            } else {
                // A dropped receiver would end the session
                std::future::pending::<()>().await;
                drop(event_rx);
            }
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        input_tx
            .send(DesktopInput::Pointer {
                x: 1,
                y: 1,
                buttons: 0,
            })
            .await
            .unwrap();

        // Times out if input is stuck behind undelivered frames
        let counts = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        session.abort();
        viewer.abort();
        counts
    }

    #[tokio::test(start_paused = true)]
    async fn input_reaches_the_target_while_the_viewer_is_stalled() {
        assert_eq!(request_counts(false).await, (1, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn one_request_follows_each_complete_update() {
        assert_eq!(request_counts(true).await, (1, 1));
    }

    /// Each rectangle is 16 bytes from the target and 33 MB once decoded.
    #[tokio::test(start_paused = true)]
    async fn a_flood_of_one_colour_images_waits_for_the_viewer_and_can_be_aborted() {
        const FLOOD: u16 = 50;
        let (ours, mut theirs) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            serve_handshake(&mut theirs, 3840, 2160).await;
            let mut update = vec![0, 0];
            update.extend(FLOOD.to_be_bytes());
            for _ in 0..FLOOD {
                // 3840x2160 at 0,0 in Tight encoding: a fill, and its colour
                update.extend([0, 0, 0, 0, 15, 0, 8, 112, 0, 0, 0, 7, 0x80, 1, 2, 3]);
            }
            theirs.write_all(&update).await.unwrap();
            // A closed connection would end the session
            std::future::pending::<()>().await;
        });
        let client = client(ours, VncEncoding::Tight).await;

        let (event_tx, mut event_rx) = DesktopEventSender::channel(1024);
        let (_input_tx, mut input_rx) = channel(1);
        let (abort_tx, mut abort_rx) = unbounded_channel();
        let session = tokio::spawn(async move {
            until_aborted(&mut abort_rx, pump(&client, &event_tx, &mut input_rx)).await
        });

        // The paused clock only moves on once nothing else can
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!session.is_finished());
        let mut images = 0;
        // The desktop's size, and then two images: a third exceeds the limit
        assert_eq!(event_rx.len(), 3);
        for _ in 0..3 {
            if let Some(DesktopEvent::RawImage { data, .. }) = event_rx.recv().await {
                assert_eq!(data.len(), 3840 * 2160 * 4);
                images += 1;
            }
        }
        assert_eq!(images, 2);

        // Those were freed, so two more came, and the next one waits again
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(event_rx.len(), 2);
        abort_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        server.abort();
    }

    struct NoSecrets;

    impl SecretResolver for NoSecrets {
        fn resolve<'a, 'b, 'r>(
            &'a self,
            reference: &'b SecretRef,
        ) -> BoxFuture<'r, Result<Secret<String>, SecretError>>
        where
            'a: 'r,
            'b: 'r,
        {
            Box::pin(async {
                Err(SecretError::BackendNotConfigured {
                    backend: reference.backend.clone(),
                })
            })
        }
    }

    /// A client of a target on a local listener, and the target's end of the connection.
    async fn connected_client() -> (DesktopClientHandles, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let handles = spawn_client(
            TargetVncOptions {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                auth: VncTargetAuth::None(warpgate_common::VncTargetNoneAuth {}),
            },
            PROXY_ENCODINGS,
            Arc::new(NoSecrets),
        );
        (handles, listener.accept().await.unwrap().0)
    }

    /// Aborts the client and waits until it has closed its connection to the target.
    async fn assert_abort_disconnects(handles: &DesktopClientHandles, mut target: TcpStream) {
        handles.abort_tx.send(()).unwrap();
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(5), target.read_to_end(&mut rest));
        assert!(closed.await.is_ok(), "the connection is still open");
    }

    #[tokio::test]
    async fn an_abort_ends_the_wait_for_a_silent_target() {
        let (handles, target) = connected_client().await;
        assert_abort_disconnects(&handles, target).await;
    }

    /// The target has stopped reading, so the client waits to pass on the viewer's input.
    #[tokio::test]
    async fn an_abort_ends_the_wait_for_a_target_that_does_not_read() {
        let (mut handles, mut target) = connected_client().await;
        serve_handshake(&mut target, 16, 16).await;
        tokio::spawn(async move { while handles.event_rx.recv().await.is_some() {} });
        let text = "x".repeat(4096);
        while handles
            .input_tx
            .send_timeout(
                DesktopInput::Clipboard(text.clone().into()),
                Duration::from_secs(1),
            )
            .await
            .is_ok()
        {}

        handles.abort_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handles.input_tx.closed())
            .await
            .expect("the client ended");
    }
}
