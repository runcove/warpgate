//! Limits on what a target can make the Graphics Pipeline allocate or keep.
//!
//! [`LimitedGraphics`] takes the place of [`GraphicsPipelineClient`] on the channel. It
//! decompresses each message itself and hands the commands on one at a time, after checking
//! what each would cost. The session ends when one goes over a limit.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ironrdp_core::{Decode as _, ReadCursor, decode_cursor, encode_vec, impl_as_any};
use ironrdp_dvc::{DvcClientProcessor, DvcMessage, DvcProcessor};
use ironrdp_egfx::client::GraphicsPipelineClient;
use ironrdp_egfx::pdu::{DeleteSurfacePdu, GfxPdu};
use ironrdp_graphics::progressive::TILE_DIM;
use ironrdp_graphics::zgfx;
use ironrdp_pdu::codecs::rfx::RfxRectangle;
use ironrdp_pdu::codecs::rfx::progressive::{
    ProgressiveBlockHeader, ProgressiveBlockType, ProgressiveRegion,
};
use ironrdp_pdu::geometry::{ExclusiveRectangle, InclusiveRectangle};
use ironrdp_pdu::{PduResult, decode_err, encode_err, pdu_other_err};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStageOutput, SessionResult, composite_graphics_pipeline};
use warpgate_core::{MAX_FRAME_BYTES, check_desktop_size};

use super::GraphicsPipelineOutput;
use super::limits::MAX_GRAPHICS_MESSAGE;

/// The most commands in one message. Each can call for an answer.
const MAX_GRAPHICS_PDUS: usize = 65_536;

/// The most RemoteFX Progressive tiles kept for all surfaces together, about 60 KiB each, and
/// the most one update may paint, 16 KiB each. The largest desktop has 4,096.
const MAX_PROGRESSIVE_TILES: usize = 8_192;

/// The most blocks and tiles in one RemoteFX Progressive update, painted or not. Classic
/// RemoteFX has the same limit on tiles in its decoder.
const MAX_PROGRESSIVE_BLOCKS: usize = 65_536;

/// The most changed regions waiting to be painted, next to the compositor's own limit on their
/// pixels.
const MAX_CHANGED_REGIONS: usize = 1024 * 1024;

pub(super) struct LimitedGraphics {
    inner: GraphicsPipelineClient,
    decompressor: zgfx::Decompressor,
    /// For each surface id with RemoteFX Progressive tiles, the columns and rows they can lie
    /// in. The decoder keeps them until the id is deleted, also when a reset removes the
    /// surface or the id is used again for one of another size.
    tiles: BTreeMap<u16, (u16, u16)>,
    /// Counts the regions changed by the command being handled.
    regions: Arc<AtomicUsize>,
    /// Regions changed in the unfinished frame.
    frame_regions: usize,
    /// Regions of finished frames that are not in the image yet.
    ready_regions: usize,
    /// The next update must cover the whole image, since a reset cleared it.
    repaint: bool,
}

impl LimitedGraphics {
    pub(super) fn new() -> Self {
        let output = GraphicsPipelineOutput::default();
        let regions = Arc::clone(&output.regions);
        Self {
            // With no H.264 decoder the client advertises only the non-AVC capability sets it
            // can actually decode.
            inner: GraphicsPipelineClient::new(Box::new(output), None),
            decompressor: zgfx::Decompressor::new(),
            tiles: BTreeMap::new(),
            regions,
            frame_regions: 0,
            ready_regions: 0,
            repaint: false,
        }
    }

    /// Bring `image` up to date with the finished frames, as [`ironrdp_session::ActiveStage`]
    /// does for a [`GraphicsPipelineClient`] of its own.
    pub(super) fn composite(
        &mut self,
        image: &mut DecodedImage,
        outputs: &mut Vec<ActiveStageOutput>,
    ) -> SessionResult<()> {
        let done = composite_graphics_pipeline(&mut self.inner, image)?;
        self.ready_regions = 0;
        self.repaint |= done.reset;
        outputs.extend(done.region.map(ActiveStageOutput::GraphicsUpdate));
        if self.repaint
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
            self.repaint = false;
        }
        Ok(())
    }

    fn decompress(&mut self, payload: &[u8]) -> PduResult<Vec<u8>> {
        // A message in several segments starts with its decompressed size, which the
        // decompressor holds it to. It limits a single segment to 64 MiB.
        if let [0xE1, _, _, size @ ..] = payload
            && let Some(size) = size.first_chunk()
            && usize::try_from(u32::from_le_bytes(*size)).is_ok_and(|n| n > MAX_GRAPHICS_MESSAGE)
        {
            return Err(pdu_other_err!(
                "target sent a graphics message over the size limit"
            ));
        }
        let mut message = Vec::new();
        self.decompressor
            .decompress(payload, &mut message)
            .map_err(|error| decode_err!(error))?;
        Ok(message)
    }

    /// Fails if handling `pdu` would go over a limit.
    fn check(&mut self, pdu: &GfxPdu) -> PduResult<()> {
        match pdu {
            GfxPdu::ResetGraphics(reset) => {
                let width = u16::try_from(reset.width).unwrap_or(u16::MAX);
                let height = u16::try_from(reset.height).unwrap_or(u16::MAX);
                check_desktop_size(width, height)
                    .map_err(|error| pdu_other_err!("graphics reset", source: error))
            }
            GfxPdu::WireToSurface1(update) => {
                if rectangle_bytes(&update.destination_rectangle) > MAX_FRAME_BYTES {
                    return Err(pdu_other_err!(
                        "target sent a graphics update larger than the largest desktop"
                    ));
                }
                Ok(())
            }
            GfxPdu::WireToSurface2(update) => {
                // Without the surface the session ends anyway.
                let Some(surface) = self.inner.get_surface(update.surface_id) else {
                    return Ok(());
                };
                let size = (surface.width, surface.height);
                check_progressive_update(&update.bitmap_data, size)?;
                self.reserve_tiles(update.surface_id, size)
            }
            _ => Ok(()),
        }
    }

    /// Counts the tiles the decoder may keep for a surface of this size, and makes it drop
    /// those of surfaces that no longer exist if there are too many.
    fn reserve_tiles(&mut self, surface_id: u16, (width, height): (u16, u16)) -> PduResult<()> {
        let kept = self.tiles.entry(surface_id).or_default();
        kept.0 = kept.0.max(width.div_ceil(TILE_DIM));
        kept.1 = kept.1.max(height.div_ceil(TILE_DIM));
        if self.kept_tiles() <= MAX_PROGRESSIVE_TILES {
            return Ok(());
        }
        let gone: Vec<u16> = self
            .tiles
            .keys()
            .copied()
            .filter(|id| self.inner.get_surface(*id).is_none())
            .collect();
        for surface_id in gone {
            let delete = GfxPdu::DeleteSurface(DeleteSurfacePdu { surface_id });
            let delete = encode_vec(&delete).map_err(|error| encode_err!(error))?;
            self.inner.process(0, &zgfx::wrap_uncompressed(&delete))?;
            self.tiles.remove(&surface_id);
        }
        if self.kept_tiles() > MAX_PROGRESSIVE_TILES {
            return Err(pdu_other_err!(
                "target uses too many RemoteFX Progressive tiles"
            ));
        }
        Ok(())
    }

    fn kept_tiles(&self) -> usize {
        self.tiles
            .values()
            .map(|(columns, rows)| usize::from(*columns) * usize::from(*rows))
            .sum()
    }
}

impl_as_any!(LimitedGraphics);

impl DvcProcessor for LimitedGraphics {
    fn channel_name(&self) -> &str {
        self.inner.channel_name()
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        self.inner.start(channel_id)
    }

    fn close(&mut self, channel_id: u32) {
        self.inner.close(channel_id);
    }

    fn process(&mut self, channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let message = self.decompress(payload)?;
        let mut cursor = ReadCursor::new(&message);
        let mut replies = Vec::new();
        let mut count = 0;
        while !cursor.is_empty() {
            count += 1;
            if count > MAX_GRAPHICS_PDUS {
                return Err(pdu_other_err!(
                    "target sent too many graphics commands in one message"
                ));
            }

            let rest = cursor.remaining();
            let pdu: GfxPdu = decode_cursor(&mut cursor).map_err(|error| decode_err!(error))?;
            let (bytes, _) = rest.split_at(rest.len() - cursor.len());
            self.check(&pdu)?;
            let deleted = match &pdu {
                GfxPdu::DeleteSurface(delete) => Some(delete.surface_id),
                _ => None,
            };
            let ends_frame = matches!(pdu, GfxPdu::EndFrame(_));
            let resets = matches!(pdu, GfxPdu::ResetGraphics(_));
            // It can hold a whole picture, which `inner` is about to decode again.
            drop(pdu);

            replies.extend(
                self.inner
                    .process(channel_id, &zgfx::wrap_uncompressed(bytes))?,
            );

            if let Some(surface_id) = deleted {
                self.tiles.remove(&surface_id);
            }
            self.frame_regions += self.regions.swap(0, Ordering::Relaxed);
            if ends_frame {
                self.ready_regions += std::mem::take(&mut self.frame_regions);
            }
            if resets {
                self.frame_regions = 0;
                self.ready_regions = 0;
            }
            if self.frame_regions + self.ready_regions > MAX_CHANGED_REGIONS {
                return Err(pdu_other_err!(
                    "target changed too many regions of the desktop at once"
                ));
            }
        }
        Ok(replies)
    }
}

impl DvcClientProcessor for LimitedGraphics {}

/// An invalid rectangle counts as empty: the decoder refuses it.
fn rectangle_bytes(rectangle: &ExclusiveRectangle) -> usize {
    let width = rectangle.right.saturating_sub(rectangle.left);
    let height = rectangle.bottom.saturating_sub(rectangle.top);
    usize::from(width) * usize::from(height) * 4
}

/// Fails if a RemoteFX Progressive update has too many blocks, or paints too many tiles. Each
/// of its regions is painted with every tile of the frame that it touches.
///
/// The walk is that of `decode_progressive_stream`, without keeping the blocks. Where this one
/// can't go on, the decoder can't either, and drops the update.
fn check_progressive_update(data: &[u8], (width, height): (u16, u16)) -> PduResult<()> {
    let surface = RfxRectangle {
        x: 0,
        y: 0,
        width,
        height,
    };
    let surface_tiles = touched_tiles(&surface, width, height);
    let mut cursor = ReadCursor::new(data);
    let mut blocks: usize = 0;
    let mut painted: usize = 0;
    while let Ok(header) = ProgressiveBlockHeader::decode(&mut cursor) {
        let Some(length) = usize::try_from(header.block_len)
            .ok()
            .and_then(|length| length.checked_sub(ProgressiveBlockHeader::SIZE))
            .filter(|length| *length <= cursor.len())
        else {
            break;
        };
        let body = cursor.read_slice(length);
        blocks += 1;
        if header.block_type == ProgressiveBlockType::Region {
            let Ok(region) = ProgressiveRegion::decode(&mut ReadCursor::new(body)) else {
                break;
            };
            blocks += region.tiles.len();
            painted += region
                .rects
                .iter()
                .map(|rectangle| touched_tiles(rectangle, width, height))
                .sum::<usize>()
                .min(surface_tiles);
        }
        if blocks > MAX_PROGRESSIVE_BLOCKS {
            return Err(pdu_other_err!(
                "target sent a RemoteFX Progressive update of too many blocks"
            ));
        }
        if painted > MAX_PROGRESSIVE_TILES {
            return Err(pdu_other_err!(
                "target sent a RemoteFX Progressive update that paints too many tiles"
            ));
        }
    }
    Ok(())
}

/// How many tiles of a surface of `width` by `height` lie at least partly in `rectangle`.
fn touched_tiles(rectangle: &RfxRectangle, width: u16, height: u16) -> usize {
    let along = |start: u16, length: u16, limit: u16| {
        let end = start.saturating_add(length).min(limit);
        if start < end {
            usize::from(end.div_ceil(TILE_DIM) - start / TILE_DIM)
        } else {
            0
        }
    };
    along(rectangle.x, rectangle.width, width) * along(rectangle.y, rectangle.height, height)
}

#[cfg(test)]
mod tests {
    use ironrdp_egfx::pdu::{
        Codec1Type, Codec2Type, Color, CreateSurfacePdu, EndFramePdu, MapSurfaceToOutputPdu,
        PixelFormat, ResetGraphicsPdu, SolidFillPdu, StartFramePdu, Timestamp, WireToSurface1Pdu,
        WireToSurface2Pdu,
    };
    use ironrdp_graphics::zgfx::{CompressionMode, Compressor, compress_and_wrap_egfx};
    use ironrdp_pdu::codecs::rfx::progressive::{
        ComponentCodecQuant, ProgressiveBlock, ProgressiveContextPdu, ProgressiveFrameBeginPdu,
        ProgressiveFrameEndPdu, ProgressiveSyncPdu, ProgressiveTile, TileSimple,
        encode_progressive_stream,
    };

    use super::*;
    use crate::client::limits::tests::Session;

    /// The size of a surface of 128x32 tiles, half of those that may be kept.
    const HALF: (u16, u16) = (8192, 2048);

    fn reset(width: u32, height: u32) -> GfxPdu {
        GfxPdu::ResetGraphics(ResetGraphicsPdu {
            width,
            height,
            monitors: vec![],
        })
    }

    fn create(surface_id: u16, (width, height): (u16, u16)) -> GfxPdu {
        GfxPdu::CreateSurface(CreateSurfacePdu {
            surface_id,
            width,
            height,
            pixel_format: PixelFormat::XRgb,
        })
    }

    fn map(surface_id: u16, x: u32, y: u32) -> GfxPdu {
        GfxPdu::MapSurfaceToOutput(MapSurfaceToOutputPdu {
            surface_id,
            output_origin_x: x,
            output_origin_y: y,
        })
    }

    fn start_frame(frame_id: u32) -> GfxPdu {
        GfxPdu::StartFrame(StartFramePdu {
            timestamp: Timestamp {
                milliseconds: 0,
                seconds: 0,
                minutes: 0,
                hours: 0,
            },
            frame_id,
        })
    }

    fn end_frame(frame_id: u32) -> GfxPdu {
        GfxPdu::EndFrame(EndFramePdu { frame_id })
    }

    fn rectangle(left: u16, top: u16, right: u16, bottom: u16) -> ExclusiveRectangle {
        ExclusiveRectangle {
            left,
            top,
            right,
            bottom,
        }
    }

    /// Fills parts of surface 1 with the RGB color 1, 2, 3.
    fn fill(rectangles: Vec<ExclusiveRectangle>) -> GfxPdu {
        GfxPdu::SolidFill(SolidFillPdu {
            surface_id: 1,
            fill_pixel: Color {
                b: 3,
                g: 2,
                r: 1,
                xa: 0,
            },
            rectangles,
        })
    }

    fn bitmap(
        codec_id: Codec1Type,
        destination_rectangle: ExclusiveRectangle,
        bitmap_data: Vec<u8>,
    ) -> GfxPdu {
        GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id: 1,
            codec_id,
            pixel_format: PixelFormat::XRgb,
            destination_rectangle,
            bitmap_data,
        })
    }

    fn progressive(surface_id: u16, blocks: &[ProgressiveBlock]) -> GfxPdu {
        GfxPdu::WireToSurface2(WireToSurface2Pdu {
            surface_id,
            codec_id: Codec2Type::RemoteFxProgressive,
            codec_context_id: 7,
            pixel_format: PixelFormat::XRgb,
            bitmap_data: encode_progressive_stream(blocks).unwrap(),
        })
    }

    fn region(rects: Vec<RfxRectangle>, tiles: Vec<ProgressiveTile<'_>>) -> ProgressiveBlock<'_> {
        ProgressiveBlock::Region(ProgressiveRegion {
            tile_size: 0x40,
            rects,
            quant_vals: vec![ComponentCodecQuant::LOSSLESS],
            quant_prog_vals: vec![],
            flags: 0,
            tiles,
        })
    }

    fn area((width, height): (u16, u16)) -> RfxRectangle {
        RfxRectangle {
            x: 0,
            y: 0,
            width,
            height,
        }
    }

    /// An update with `regions`, each of which has these rectangles and no tiles.
    fn repaint(surface_id: u16, regions: u16, rects: &[RfxRectangle]) -> GfxPdu {
        let mut blocks = vec![
            ProgressiveBlock::Sync(ProgressiveSyncPdu),
            ProgressiveBlock::Context(ProgressiveContextPdu {
                context_id: 0,
                tile_size: 0x40,
                flags: 0,
            }),
            ProgressiveBlock::FrameBegin(ProgressiveFrameBeginPdu {
                frame_index: 0,
                region_count: regions,
            }),
        ];
        blocks.extend((0..regions).map(|_| region(rects.to_vec(), vec![])));
        blocks.push(ProgressiveBlock::FrameEnd(ProgressiveFrameEndPdu));
        progressive(surface_id, &blocks)
    }

    /// Creates a surface and paints one tile of it.
    fn use_tiles(session: &mut Session, surface_id: u16, size: (u16, u16)) -> anyhow::Result<()> {
        session.graphics(&[
            create(surface_id, size),
            repaint(surface_id, 1, &[area((64, 64))]),
        ])?;
        Ok(())
    }

    fn updates(outputs: &[ActiveStageOutput]) -> Vec<InclusiveRectangle> {
        outputs
            .iter()
            .filter_map(|output| match output {
                ActiveStageOutput::GraphicsUpdate(region) => Some(region.clone()),
                _ => None,
            })
            .collect()
    }

    fn rgb(session: &Session, x: usize, y: usize) -> Vec<u8> {
        let start = (y * usize::from(session.image.width()) + x) * 4;
        session
            .image
            .data()
            .iter()
            .skip(start)
            .take(3)
            .copied()
            .collect()
    }

    #[track_caller]
    fn assert_refused<T>(result: anyhow::Result<T>, reason: &str) {
        let error = result.map(|_| "accepted").unwrap_err();
        assert!(format!("{error:#}").contains(reason), "{error:#}");
    }

    #[test]
    fn an_oversized_reset_leaves_the_image_alone() {
        let mut session = Session::with_graphics();
        let size = |session: &Session| (session.image.width(), session.image.height());
        session.graphics(&[reset(1920, 1080)]).unwrap();
        assert_eq!(size(&session), (1920, 1080));
        assert_refused(session.graphics(&[reset(16384, 4096)]), "16384x4096");
        assert_eq!(size(&session), (1920, 1080));
    }

    #[test]
    fn the_first_update_after_a_reset_covers_the_whole_image() {
        let mut session = Session::with_graphics();
        let outputs = session.graphics(&[reset(320, 200)]).unwrap();
        assert_eq!(updates(&outputs), []);

        let outputs = session
            .graphics(&[
                create(1, (100, 50)),
                map(1, 20, 30),
                start_frame(1),
                fill(vec![rectangle(10, 10, 14, 14)]),
                end_frame(1),
            ])
            .unwrap();
        let whole = InclusiveRectangle {
            left: 0,
            top: 0,
            right: 319,
            bottom: 199,
        };
        assert_eq!(updates(&outputs), [whole]);

        let outputs = session
            .graphics(&[
                start_frame(2),
                fill(vec![rectangle(10, 10, 14, 14)]),
                end_frame(2),
            ])
            .unwrap();
        let filled = InclusiveRectangle {
            left: 30,
            top: 40,
            right: 33,
            bottom: 43,
        };
        assert_eq!(updates(&outputs), [filled]);
    }

    #[test]
    fn the_declared_size_of_a_message_is_limited() {
        let declare = |size: usize| {
            let mut message = vec![0xE1, 1, 0];
            message.extend(u32::try_from(size).unwrap().to_le_bytes());
            message.extend([2, 0, 0, 0, 0x04, 0]);
            let result = Session::with_graphics().graphics_data(message);
            format!("{:#}", result.unwrap_err())
        };
        // The second is refused as well, since the message is shorter than it says.
        assert!(declare(MAX_GRAPHICS_MESSAGE + 1).contains("over the size limit"));
        assert!(!declare(MAX_GRAPHICS_MESSAGE).contains("over the size limit"));
    }

    #[test]
    fn the_commands_in_a_message_are_limited() {
        let send = |count| Session::with_graphics().graphics(&vec![end_frame(1); count]);
        send(MAX_GRAPHICS_PDUS).unwrap();
        assert_refused(send(MAX_GRAPHICS_PDUS + 1), "too many graphics commands");
    }

    #[test]
    fn the_progressive_tiles_of_all_surfaces_are_limited() {
        let mut session = Session::with_graphics();
        use_tiles(&mut session, 1, HALF).unwrap();
        use_tiles(&mut session, 2, HALF).unwrap();
        assert_refused(use_tiles(&mut session, 3, (64, 64)), "uses too many");
    }

    #[test]
    fn progressive_tiles_count_at_the_largest_size_an_id_had() {
        let mut session = Session::with_graphics();
        for surface_id in [1, 2] {
            use_tiles(&mut session, surface_id, HALF).unwrap();
            use_tiles(&mut session, surface_id, (64, 64)).unwrap();
        }
        assert_refused(use_tiles(&mut session, 3, (64, 64)), "uses too many");
    }

    #[test]
    fn progressive_tiles_of_removed_surfaces_make_room() {
        let mut session = Session::with_graphics();
        use_tiles(&mut session, 1, HALF).unwrap();
        use_tiles(&mut session, 2, HALF).unwrap();
        session.graphics(&[reset(1920, 1080)]).unwrap();
        use_tiles(&mut session, 3, HALF).unwrap();

        let mut graphics = session.stage.get_dvc_mut::<LimitedGraphics>().unwrap();
        let tiles = &graphics.processor_mut().tiles;
        assert_eq!(tiles.keys().collect::<Vec<_>>(), [&3]);
    }

    #[test]
    fn the_tiles_one_progressive_update_paints_are_limited() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, HALF)]).unwrap();
        // Two rectangles over the same tiles count once.
        let whole = [area(HALF), area(HALF)];
        session.graphics(&[repaint(1, 2, &whole)]).unwrap();
        assert_refused(
            session.graphics(&[repaint(1, 3, &whole)]),
            "paints too many tiles",
        );
    }

    #[test]
    fn the_blocks_of_one_progressive_update_are_limited() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (64, 64))]).unwrap();
        let sync = ProgressiveBlock::Sync(ProgressiveSyncPdu);
        let tile = ProgressiveTile::Simple(TileSimple {
            quant_idx_y: 0,
            quant_idx_cb: 0,
            quant_idx_cr: 0,
            x_idx: 0,
            y_idx: 0,
            flags: 0,
            y_data: &[],
            cb_data: &[],
            cr_data: &[],
            tail_data: &[],
        });
        let tiles = region(vec![area((64, 64))], vec![tile; MAX_PROGRESSIVE_BLOCKS - 1]);
        for mut blocks in [vec![sync.clone(); MAX_PROGRESSIVE_BLOCKS], vec![tiles]] {
            session.graphics(&[progressive(1, &blocks)]).unwrap();
            blocks.push(sync.clone());
            assert_refused(
                session.graphics(&[progressive(1, &blocks)]),
                "of too many blocks",
            );
        }
    }

    #[test]
    fn the_rectangle_of_an_update_is_limited() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (64, 64))]).unwrap();
        let mut send = |width, height| {
            let rectangle = rectangle(0, 0, width, height);
            session.graphics(&[bitmap(Codec1Type::Planar, rectangle, vec![])])
        };
        send(8192, 2048).unwrap();
        assert_refused(send(8193, 2048), "larger than the largest desktop");
    }

    /// `count` changed regions, none of which covers the one before it.
    fn changes(count: usize) -> Vec<GfxPdu> {
        let pixels = [rectangle(0, 0, 1, 1), rectangle(1, 0, 2, 1)];
        let pixels: Vec<_> = pixels.into_iter().cycle().take(count).collect();
        pixels
            .chunks(usize::from(u16::MAX))
            .map(|pixels| fill(pixels.to_vec()))
            .collect()
    }

    #[test]
    fn the_changed_regions_of_a_frame_are_limited() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (64, 64))]).unwrap();
        session.graphics(&changes(MAX_CHANGED_REGIONS)).unwrap();
        assert_refused(session.graphics(&changes(1)), "changed too many regions");
    }

    #[test]
    fn changed_regions_count_until_they_are_painted() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (64, 64))]).unwrap();
        let mut frame = changes(MAX_CHANGED_REGIONS / 2 + 1);
        frame.push(end_frame(1));
        session.graphics(&frame).unwrap();
        session.graphics(&frame).unwrap();
        assert_refused(
            session.graphics(&[frame.clone(), frame].concat()),
            "changed too many regions",
        );
    }

    #[test]
    fn ordinary_updates_are_painted_and_acknowledged() {
        let mut session = Session::with_graphics();
        let mut compressor = Compressor::new();
        // The second message refers back to the first one.
        for red in [10, 20] {
            let pixels = [30, 20, red, 0].repeat(64 * 64);
            let message: Vec<u8> = [
                reset(64, 64),
                create(1, (64, 64)),
                map(1, 0, 0),
                start_frame(1),
                bitmap(Codec1Type::Uncompressed, rectangle(0, 0, 64, 64), pixels),
                fill(vec![rectangle(8, 8, 16, 16)]),
                end_frame(1),
            ]
            .iter()
            .flat_map(|pdu| encode_vec(pdu).unwrap())
            .collect();
            let message =
                compress_and_wrap_egfx(&message, &mut compressor, CompressionMode::Always).unwrap();
            let outputs = session.graphics_data(message).unwrap();

            assert_eq!(rgb(&session, 0, 0), [red, 20, 30]);
            assert_eq!(rgb(&session, 63, 63), [red, 20, 30]);
            assert_eq!(rgb(&session, 8, 8), [1, 2, 3]);
            assert_eq!(rgb(&session, 15, 15), [1, 2, 3]);
            assert_eq!(rgb(&session, 16, 16), [red, 20, 30]);
            assert!(
                outputs
                    .iter()
                    .any(|output| matches!(output, ActiveStageOutput::ResponseFrame(_)))
            );
        }
    }
}
