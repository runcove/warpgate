//! Limits on what a target can make the client session keep.
//!
//! A message that arrives in pieces is kept until its last piece, and the target alone says
//! how long it is and how many there are. The session ends when one grows over its limit.

use std::sync::{Arc, Weak};

use anyhow::{Result, bail};
use ironrdp_core::{ReadCursor, decode_cursor};
use ironrdp_graphics::pointer::DecodedPointer;
use ironrdp_pdu::fast_path::{FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_session::ActiveStageOutput;
use ironrdp_session::image::DecodedImage;
use ironrdp_svc::StaticChannelSet;
use warpgate_core::MAX_FRAME_BYTES;

const MIB: usize = 1024 * 1024;

/// The longest message on a static channel, the same as for what a viewer sends. Clipboard
/// contents arrive as one message, in UTF-16.
const MAX_STATIC_MESSAGE: usize = 64 * MIB;

/// The longest message on a dynamic channel with the Graphics Pipeline: one uncompressed
/// picture of the largest desktop, and its headers.
pub(super) const MAX_GRAPHICS_MESSAGE: usize = MAX_FRAME_BYTES + MIB;

/// The longest message on a dynamic channel without it. Display Control is then the only one,
/// and its messages are a few bytes long.
pub(super) const MAX_CONTROL_MESSAGE: usize = MIB;

/// The longest fast-path update. The client advertises 8 MiB; this leaves room for a target
/// that sends a whole picture regardless.
const MAX_FAST_PATH_UPDATE: usize = MAX_FRAME_BYTES + MIB;

/// The longest fast-path pointer update. The largest pointer, 384x384, takes about 600 KiB.
const MAX_FAST_PATH_POINTER: usize = MIB;

/// All pointers in the session's cache. The client advertises 32 of them, and as many of the
/// largest take 18 MiB.
const MAX_POINTER_CACHE: usize = 32 * MIB;

/// How many of them, whatever their size: 32 times as many as the client advertises.
const MAX_CACHED_POINTERS: usize = 1024;

/// The most graphics pixels drawn before other tasks get a turn: the largest desktop.
const MAX_PIXELS_PER_TURN: usize = MAX_FRAME_BYTES / 4;

pub(super) fn limit_static_channels(mut channels: StaticChannelSet) -> StaticChannelSet {
    channels.set_max_message_size(MAX_STATIC_MESSAGE);
    channels
}

/// Limits on what the session keeps from one frame to the next without one of its own, and
/// what else has to be known of the frames before.
#[derive(Default)]
pub(super) struct SessionLimits {
    pub(super) fast_path: FastPathLimit,
    pub(super) pointers: PointerLimit,
    pub(super) repaint: FullRepaint,
    /// Pixels drawn by graphics messages since other tasks last got a turn.
    pub(super) pixels: usize,
}

impl SessionLimits {
    /// Lets other tasks run after a lot of drawing. Reading the next frame doesn't wait while
    /// the target keeps sending, and an abort only takes effect when this task waits.
    pub(super) async fn take_turns(&mut self) {
        if self.pixels >= MAX_PIXELS_PER_TURN {
            self.pixels = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// Whether the next update must cover the whole image, since a graphics reset cleared it. The
/// graphics channel can be closed before that update.
#[derive(Default)]
pub(super) struct FullRepaint(pub(super) bool);

impl FullRepaint {
    pub(super) fn widen(&mut self, image: &DecodedImage, outputs: &mut [ActiveStageOutput]) {
        if self.0
            && let Some(region) = outputs.iter_mut().find_map(|output| match output {
                ActiveStageOutput::GraphicsUpdate(region) => Some(region),
                _ => None,
            })
        {
            *region = InclusiveRectangle {
                left: 0,
                top: 0,
                right: image.width().saturating_sub(1),
                bottom: image.height().saturating_sub(1),
            };
            self.0 = false;
        }
    }
}

/// Follows how much of an unfinished fast-path update the session keeps.
#[derive(Default)]
pub(super) struct FastPathLimit {
    kept: usize,
}

impl FastPathLimit {
    /// Fails if `frame` makes an update too long. A frame that can't be decoded passes: the
    /// session either drops it or reports the error itself.
    pub(super) fn check(&mut self, frame: &[u8]) -> Result<()> {
        let mut cursor = ReadCursor::new(frame);
        if decode_cursor::<FastPathHeader>(&mut cursor).is_err() {
            return Ok(());
        }
        while !cursor.is_empty() {
            let Ok(update) = decode_cursor::<FastPathUpdatePdu<'_>>(&mut cursor) else {
                return Ok(());
            };
            let size = match update.fragmentation {
                Fragmentation::Single | Fragmentation::First => update.data.len(),
                Fragmentation::Next | Fragmentation::Last => {
                    self.kept.saturating_add(update.data.len())
                }
            };
            let limit = match update.update_code {
                UpdateCode::ColorPointer | UpdateCode::NewPointer | UpdateCode::LargePointer => {
                    MAX_FAST_PATH_POINTER
                }
                _ => MAX_FAST_PATH_UPDATE,
            };
            if size > limit {
                bail!("target sent a fast-path update of more than {limit} bytes");
            }
            self.kept = match update.fragmentation {
                Fragmentation::First | Fragmentation::Next => size,
                Fragmentation::Single | Fragmentation::Last => 0,
            };
        }
        Ok(())
    }
}

/// Follows the pointers in the session's cache, which holds one for each index the target
/// names. Every pointer that enters the cache is also handed out, so those still alive are the
/// ones it holds.
#[derive(Default)]
pub(super) struct PointerLimit(Vec<Weak<DecodedPointer>>);

impl PointerLimit {
    pub(super) fn check(&mut self, outputs: &[ActiveStageOutput]) -> Result<()> {
        for output in outputs {
            let ActiveStageOutput::PointerBitmap(pointer) = output else {
                continue;
            };
            let pointer = Arc::downgrade(pointer);
            self.0.retain(|known| known.strong_count() > 0);
            if self.0.iter().any(|known| known.ptr_eq(&pointer)) {
                continue;
            }
            self.0.push(pointer);
            let kept: usize = self
                .0
                .iter()
                .filter_map(Weak::upgrade)
                .map(|pointer| pointer.bitmap_data.len())
                .sum();
            if kept > MAX_POINTER_CACHE || self.0.len() > MAX_CACHED_POINTERS {
                bail!("target cached too many pointers");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::any::TypeId;
    use std::borrow::Cow;

    use futures::FutureExt as _;
    use ironrdp_cliprdr::CliprdrClient;
    use ironrdp_cliprdr::pdu::{ClipboardPdu, OwnedFormatDataResponse};
    use ironrdp_core::{Encode, encode_vec};
    use ironrdp_dvc::DrdynvcClient;
    use ironrdp_dvc::pdu::{
        CapabilitiesRequestPdu, CapsVersion, ClosePdu, CreateRequestPdu, DataFirstCompressedPdu,
        DataFirstPdu, DataPdu, DrdynvcDataPdu, DrdynvcServerPdu,
    };
    use ironrdp_egfx::pdu::{CapabilitiesConfirmPdu, CapabilitiesV8Flags, CapabilitySet, GfxPdu};
    use ironrdp_graphics::image_processing::PixelFormat;
    use ironrdp_graphics::zgfx;
    use ironrdp_pdu::Action;
    use ironrdp_pdu::bitmap::{BitmapData, BitmapUpdateData, Compression};
    use ironrdp_pdu::fast_path::EncryptionFlags;
    use ironrdp_pdu::mcs::SendDataIndication;
    use ironrdp_pdu::pointer::{LargePointerAttribute, Point16};
    use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
    use ironrdp_pdu::x224::X224;
    use ironrdp_session::image::DecodedImage;
    use ironrdp_session::{ActiveStage, ActiveStageBuilder};
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
    use warpgate_core::{DesktopConnectionError, MAX_CLIPBOARD_BYTES, until_aborted};

    use super::super::{ClientClipboardSink, ClipboardOut, dynamic_channels, process_pdu};
    use super::*;
    use crate::clipboard::Clipboard;

    const DRDYNVC: u16 = 1004;
    const CLIPRDR: u16 = 1005;
    const DYNAMIC: u32 = 7;
    /// The size of a channel chunk and of a fast-path fragment.
    const CHUNK: usize = 1600;
    const FRAGMENT: usize = 16_000;

    /// A session right after connecting, fed the way `active_loop` does.
    pub(in crate::client) struct Session {
        pub(in crate::client) stage: ActiveStage,
        pub(in crate::client) image: DecodedImage,
        pub(in crate::client) limits: SessionLimits,
        clipboard_rx: UnboundedReceiver<ClipboardOut>,
    }

    impl Session {
        fn new(graphics_pipeline: bool) -> Self {
            let (clipboard_tx, clipboard_rx) = unbounded_channel();
            let clipboard = Clipboard::deferred(ClientClipboardSink(clipboard_tx));
            let mut channels = StaticChannelSet::new();
            channels.insert(dynamic_channels(graphics_pipeline));
            channels.insert(CliprdrClient::new(Box::new(clipboard.backend())));
            channels.attach_channel_id(TypeId::of::<DrdynvcClient>(), DRDYNVC);
            channels.attach_channel_id(TypeId::of::<CliprdrClient>(), CLIPRDR);
            let stage = ActiveStageBuilder {
                static_channels: limit_static_channels(channels),
                user_channel_id: 1002,
                io_channel_id: 1003,
                message_channel_id: None,
                share_id: 1,
                compression_type: None,
                enable_server_pointer: true,
                pointer_software_rendering: false,
            }
            .build();
            Self {
                stage,
                image: DecodedImage::new(PixelFormat::RgbA32, 800, 600),
                limits: SessionLimits::default(),
                clipboard_rx,
            }
        }

        fn process(&mut self, action: Action, frame: &[u8]) -> Result<Vec<ActiveStageOutput>> {
            process_pdu(
                &mut self.stage,
                &mut self.image,
                &mut self.limits,
                action,
                frame,
                None,
            )
        }

        /// One chunk of a static channel message that is `length` long in all.
        fn chunk(
            &mut self,
            channel_id: u16,
            length: usize,
            flags: ChannelControlFlags,
            data: &[u8],
        ) -> Result<Vec<ActiveStageOutput>> {
            let mut user_data = encode_vec(&ChannelPduHeader {
                length: u32::try_from(length).unwrap(),
                flags,
            })
            .unwrap();
            user_data.extend_from_slice(data);
            let frame = encode_vec(&X224(SendDataIndication {
                initiator_id: 1002,
                channel_id,
                user_data: Cow::Owned(user_data),
            }))
            .unwrap();
            self.process(Action::X224, &frame)
        }

        /// A whole static channel message.
        fn message(
            &mut self,
            channel_id: u16,
            message: &impl Encode,
        ) -> Result<Vec<ActiveStageOutput>> {
            let mut outputs = Vec::new();
            let data = encode_vec(message).unwrap();
            let last = data.len().div_ceil(CHUNK) - 1;
            for (i, chunk) in data.chunks(CHUNK).enumerate() {
                let mut flags = ChannelControlFlags::empty();
                flags.set(ChannelControlFlags::FLAG_FIRST, i == 0);
                flags.set(ChannelControlFlags::FLAG_LAST, i == last);
                outputs.extend(self.chunk(channel_id, data.len(), flags, chunk)?);
            }
            Ok(outputs)
        }

        fn dynamic(&mut self, data: DrdynvcDataPdu) -> Result<Vec<ActiveStageOutput>> {
            self.message(DRDYNVC, &DrdynvcServerPdu::Data(data))
        }

        fn open_dynamic_channel(&mut self, name: &str) {
            let capabilities = CapabilitiesRequestPdu::new(CapsVersion::V2, Some([0; 4]));
            self.message(DRDYNVC, &DrdynvcServerPdu::Capabilities(capabilities))
                .unwrap();
            let create = CreateRequestPdu::new(DYNAMIC, name.to_owned());
            self.message(DRDYNVC, &DrdynvcServerPdu::Create(create))
                .unwrap();
        }

        /// A session with the Graphics Pipeline ready for use.
        pub(in crate::client) fn with_graphics() -> Self {
            let mut session = Self::new(true);
            session.open_dynamic_channel(ironrdp_egfx::CHANNEL_NAME);
            let capabilities = CapabilitySet::V8 {
                flags: CapabilitiesV8Flags::empty(),
            };
            let confirm = CapabilitiesConfirmPdu::from_typed(&capabilities);
            session
                .graphics(&[GfxPdu::CapabilitiesConfirm(confirm)])
                .unwrap();
            session
        }

        /// One graphics message with these commands.
        pub(in crate::client) fn graphics(
            &mut self,
            pdus: &[GfxPdu],
        ) -> Result<Vec<ActiveStageOutput>> {
            let data: Vec<u8> = pdus
                .iter()
                .flat_map(|pdu| encode_vec(pdu).unwrap())
                .collect();
            self.graphics_data(zgfx::wrap_uncompressed(&data))
        }

        /// One graphics message as it is on the wire.
        pub(in crate::client) fn graphics_data(
            &mut self,
            data: Vec<u8>,
        ) -> Result<Vec<ActiveStageOutput>> {
            self.dynamic(DrdynvcDataPdu::Data(DataPdu::new(DYNAMIC, data)))
        }

        fn fragment(
            &mut self,
            update_code: UpdateCode,
            fragmentation: Fragmentation,
            data: &[u8],
        ) -> Result<Vec<ActiveStageOutput>> {
            let update = encode_vec(&FastPathUpdatePdu {
                fragmentation,
                update_code,
                compression_flags: None,
                compression_type: None,
                data,
            })
            .unwrap();
            let mut frame =
                encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), update.len())).unwrap();
            frame.extend_from_slice(&update);
            self.process(Action::FastPath, &frame)
        }

        /// Closes the channel of the Graphics Pipeline.
        pub(in crate::client) fn close_graphics(&mut self) {
            let close = DrdynvcServerPdu::Close(ClosePdu::new(DYNAMIC));
            self.message(DRDYNVC, &close).unwrap();
        }

        /// An update of the first 4x4 pixels without the Graphics Pipeline.
        pub(in crate::client) fn bitmap_update(&mut self) -> Result<Vec<ActiveStageOutput>> {
            let update = encode_vec(&BitmapUpdateData {
                rectangles: vec![BitmapData {
                    rectangle: InclusiveRectangle {
                        left: 0,
                        top: 0,
                        right: 3,
                        bottom: 3,
                    },
                    width: 4,
                    height: 4,
                    bits_per_pixel: 16,
                    compression_flags: Compression::empty(),
                    compressed_data_header: None,
                    bitmap_data: &[0xff; 4 * 4 * 2],
                }],
            })
            .unwrap();
            self.fragment(UpdateCode::Bitmap, Fragmentation::Single, &update)
        }

        /// The largest pointer there is, for `cache_index`.
        fn pointer(&mut self, cache_index: u16) -> Result<()> {
            self.pointer_of(cache_index, 384)
        }

        /// A square pointer with edges of `side`, for `cache_index`.
        fn pointer_of(&mut self, cache_index: u16, side: u16) -> Result<()> {
            let edge = usize::from(side);
            let update = encode_vec(&LargePointerAttribute {
                xor_bpp: 32,
                cache_index,
                hot_spot: Point16 { x: 0, y: 0 },
                width: side,
                height: side,
                xor_mask: &vec![0xff; edge * edge * 4],
                and_mask: &vec![0; edge * edge.div_ceil(16) * 2],
            })
            .unwrap();
            let last = update.len().div_ceil(FRAGMENT) - 1;
            for (i, data) in update.chunks(FRAGMENT).enumerate() {
                let fragmentation = match i {
                    0 if last == 0 => Fragmentation::Single,
                    0 => Fragmentation::First,
                    i if i == last => Fragmentation::Last,
                    _ => Fragmentation::Next,
                };
                self.fragment(UpdateCode::LargePointer, fragmentation, data)?;
            }
            Ok(())
        }

        /// Copies `length` letters on the target and returns the text that arrives.
        fn copied_text(&mut self, length: usize) -> String {
            let contents = OwnedFormatDataResponse::new_unicode_string(&"a".repeat(length));
            self.message(CLIPRDR, &ClipboardPdu::FormatDataResponse(contents))
                .unwrap();
            match self.clipboard_rx.try_recv() {
                Ok(ClipboardOut::Text(text)) => text,
                other => panic!("expected a text, got {other:?}"),
            }
        }
    }

    /// The clipboard takes 10 MiB of UTF-16, two bytes for each of these letters.
    const LONGEST_TEXT: usize = MAX_CLIPBOARD_BYTES / 2;

    #[test]
    fn the_longest_clipboard_text_arrives_whole() {
        let text = Session::new(false).copied_text(LONGEST_TEXT);
        assert_eq!(text.len(), LONGEST_TEXT);
        assert!(text.bytes().all(|byte| byte == b'a'));
    }

    #[test]
    fn a_longer_clipboard_text_is_cut_and_the_session_goes_on() {
        let mut session = Session::new(false);
        assert_eq!(session.copied_text(4 * LONGEST_TEXT).len(), LONGEST_TEXT);
        assert_eq!(session.copied_text(5), "aaaaa");
    }

    #[test]
    fn a_static_channel_message_over_the_limit_ends_the_session() {
        let first = |length| {
            Session::new(false).chunk(CLIPRDR, length, ChannelControlFlags::FLAG_FIRST, &[0; 16])
        };
        assert!(first(MAX_STATIC_MESSAGE).is_ok());
        assert!(first(MAX_STATIC_MESSAGE + 1).is_err());
    }

    #[test]
    fn a_dynamic_channel_message_over_the_limit_ends_the_session() {
        // Decompresses to 8,192 zero bytes.
        let compressed = [0xE0, 0x26, 0x00, 0x44, 0x3F, 0xFD, 0xFF, 0xE0, 0x05];
        for (graphics_pipeline, limit) in
            [(false, MAX_CONTROL_MESSAGE), (true, MAX_GRAPHICS_MESSAGE)]
        {
            let send = |data| {
                let mut session = Session::new(graphics_pipeline);
                session.open_dynamic_channel(ironrdp_displaycontrol::CHANNEL_NAME);
                session.dynamic(data)
            };
            for (length, accepted) in [(limit, true), (limit + 1, false)] {
                let length = u32::try_from(length).unwrap();
                let plain = DataFirstPdu::new(DYNAMIC, length, vec![0; 16]);
                assert_eq!(send(DrdynvcDataPdu::DataFirst(plain)).is_ok(), accepted);
                let compressed = DataFirstCompressedPdu::new(DYNAMIC, length, compressed.to_vec());
                assert_eq!(
                    send(DrdynvcDataPdu::DataFirstCompressed(compressed)).is_ok(),
                    accepted
                );
            }
        }
    }

    #[test]
    fn an_endless_fast_path_update_ends_the_session() {
        for (update_code, limit) in [
            (UpdateCode::SurfaceCommands, MAX_FAST_PATH_UPDATE),
            (UpdateCode::NewPointer, MAX_FAST_PATH_POINTER),
        ] {
            let mut session = Session::new(false);
            let data = [0; FRAGMENT];
            session
                .fragment(update_code, Fragmentation::First, &data)
                .unwrap();
            for _ in 1..limit / FRAGMENT {
                session
                    .fragment(update_code, Fragmentation::Next, &data)
                    .unwrap();
            }
            assert!(
                session
                    .fragment(update_code, Fragmentation::Next, &data)
                    .is_err()
            );
        }
    }

    #[test]
    fn too_many_cached_pointers_end_the_session() {
        let mut session = Session::new(false);
        let fitting = u16::try_from(MAX_POINTER_CACHE / (384 * 384 * 4)).unwrap();
        for cache_index in 0..fitting {
            session.pointer(cache_index).unwrap();
        }
        assert!(session.pointer(fitting).is_err());

        let mut session = Session::new(false);
        let fitting = u16::try_from(MAX_CACHED_POINTERS).unwrap();
        for cache_index in 0..fitting {
            session.pointer_of(cache_index, 1).unwrap();
        }
        assert!(session.pointer_of(fitting, 1).is_err());
    }

    #[test]
    fn a_pointer_that_replaces_another_does_not_count_twice() {
        let mut session = Session::new(false);
        for _ in 0..4 {
            for cache_index in 0..32 {
                session.pointer(cache_index).unwrap();
            }
        }
    }

    #[test]
    fn other_tasks_get_a_turn_after_a_lot_of_drawing() {
        let mut limits = SessionLimits::default();
        for (pixels, waits) in [(0, false), (MAX_PIXELS_PER_TURN - 1, false), (1, true)] {
            limits.pixels += pixels;
            assert_eq!(limits.take_turns().now_or_never().is_none(), waits);
        }
        // The count starts again.
        assert!(limits.take_turns().now_or_never().is_some());
    }

    #[tokio::test]
    async fn an_abort_takes_effect_between_two_messages_with_a_lot_of_drawing() {
        let (abort_tx, mut abort_rx) = unbounded_channel();
        let session = async {
            let mut limits = SessionLimits::default();
            for _ in 0..2 {
                limits.pixels += MAX_PIXELS_PER_TURN;
                abort_tx.send(()).unwrap();
                limits.take_turns().await;
            }
            Err(DesktopConnectionError::Handshake(anyhow::anyhow!(
                "not aborted"
            )))
        };
        until_aborted(&mut abort_rx, session).await.unwrap();
    }
}
