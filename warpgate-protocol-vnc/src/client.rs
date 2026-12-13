use std::sync::Arc;

use bytes::Bytes;
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Receiver, UnboundedReceiver, channel, unbounded_channel};
use tracing::{Instrument, debug, error, info_span, warn};
use vnc::{ClientKeyEvent, PixelFormat, VncConnector, VncEncoding, VncError, VncEvent, X11Event};
use warpgate_common::{SecretResolver, TargetVncOptions, VncTargetAuth, WarpgateError};
use warpgate_core::{
    AdmittedTarget, DESKTOP_CONNECT_TIMEOUT, DESKTOP_HANDSHAKE_TIMEOUT,
    DESKTOP_INPUT_CHANNEL_CAPACITY, DesktopClientHandles, DesktopConnectionError, DesktopEvent,
    DesktopInput, DesktopRect, DesktopState, LogonState, check_desktop_size, within_deadline,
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
        DesktopInput::Clipboard(text) => vec![X11Event::CopyText(text)],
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
    admitted: AdmittedTarget<TargetVncOptions>,
    secrets: Arc<dyn SecretResolver>,
) -> Result<DesktopClientHandles, WarpgateError> {
    spawn_approved_client(admitted, BROWSER_ENCODINGS, secrets)
}

/// Like [`connect`], but negotiates the encodings ([`PROXY_ENCODINGS`]) used by the
/// native VNC proxy's single decode-and-re-encode path, where every backend update is
/// decoded (Tight/JPEG included) and re-encoded through a minimal RFB server encoder
/// toward the viewer, and optionally recorded.
pub fn connect_for_proxy(
    admitted: AdmittedTarget<TargetVncOptions>,
    secrets: Arc<dyn SecretResolver>,
) -> Result<DesktopClientHandles, WarpgateError> {
    spawn_approved_client(admitted, PROXY_ENCODINGS, secrets)
}

fn spawn_approved_client(
    admitted: AdmittedTarget<TargetVncOptions>,
    encodings: &'static [VncEncoding],
    secrets: Arc<dyn SecretResolver>,
) -> Result<DesktopClientHandles, WarpgateError> {
    let options = admitted.specific_target().options().clone();
    Ok(spawn_client(options, encodings, secrets))
}

fn spawn_client(
    options: TargetVncOptions,
    encodings: &'static [VncEncoding],
    secrets: Arc<dyn SecretResolver>,
) -> DesktopClientHandles {
    let (event_tx, event_rx) = channel::<DesktopEvent>(1024);
    let (input_tx, input_rx) = channel::<DesktopInput>(DESKTOP_INPUT_CHANNEL_CAPACITY);
    let (abort_tx, abort_rx) = unbounded_channel::<()>();

    let span = info_span!("VNC-client", host = %options.host, port = options.port);
    tokio::spawn(
        async move {
            if let Err(error) = run(
                options,
                encodings,
                event_tx.clone(),
                input_rx,
                abort_rx,
                secrets,
            )
            .await
            {
                let _ = event_tx.send(DesktopEvent::backend_error(&error)).await;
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
    event_tx: tokio::sync::mpsc::Sender<DesktopEvent>,
    mut input_rx: Receiver<DesktopInput>,
    mut abort_rx: UnboundedReceiver<()>,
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

    // Ask for an initial full frame.
    client.input(X11Event::FullRefresh).await.ok();

    // The desktop size the target last announced. It is (0, 0) until the first
    // `SetResolution`, so nothing is accepted before the target has said how big it is.
    let mut screen = (0u16, 0u16);

    'session: loop {
        tokio::select! {
            event = client.poll_event() => {
                match event {
                    Ok(Some(event)) => {
                        if let Some(mapped) = checked_event(event, &mut screen)? {
                            if let DesktopEvent::Resize { width, height } = mapped {
                                check_desktop_size(width, height)?;
                            }
                            if event_tx.send(mapped).await.is_err() {
                                break;
                            }
                        }
                        // Keep the framebuffer flowing.
                        client.input(X11Event::Refresh).await.ok();
                    }
                    Ok(None) => {}
                    Err(error) => {
                        warn!(%error, "VNC poll error");
                        break;
                    }
                }
            }
            input = input_rx.recv() => {
                match input {
                    Some(input) => {
                        for event in map_input(input) {
                            if let Err(error) = client.input(event).await {
                                warn!(%error, "VNC input error");
                                break 'session;
                            }
                        }
                    }
                    None => break,
                }
            }
            _ = abort_rx.recv() => {
                debug!("VNC client aborted");
                break;
            }
        }
    }

    client.close().await.ok();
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

fn require_fit(rect: vnc::Rect, screen: (u16, u16)) -> Result<(), DesktopConnectionError> {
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
        VncEvent::Text(text) => DesktopEvent::Clipboard(text),
        VncEvent::Bell => DesktopEvent::Bell,
        VncEvent::Error(message) => {
            error!(%message, "VNC backend reported an error");
            DesktopEvent::backend_error(&DesktopConnectionError::Session(anyhow::anyhow!(message)))
        }
        // Everything else (including the server's pixel-format echo — we fix our own)
        // is not surfaced.
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use vnc::{Rect, VncEvent};
    use warpgate_core::{DesktopConnectionError, DesktopEvent};

    use super::{checked_event, map_event};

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
            Some(DesktopEvent::Error(message)) => message,
            other => format!("{other:?}"),
        };
        assert_eq!(shown, "Target connection failed: The target session failed");
    }
}
