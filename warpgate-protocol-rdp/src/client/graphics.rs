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
use ironrdp_egfx::pdu::{
    Codec1Type, DeleteSurfacePdu, EvictCacheEntryPdu, GfxPdu, Point, SurfaceToCachePdu,
    WireToSurface1Pdu,
};
use ironrdp_graphics::progressive::TILE_DIM;
use ironrdp_graphics::rectangle_processing::Region;
use ironrdp_graphics::{rfx, zgfx};
use ironrdp_pdu::codecs::clearcodec::{ClearCodecBitmapStream, MAX_BAND_HEIGHT, SubcodecId};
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

/// The most pixels the commands of one message may draw, copy or clear, counted as often as they
/// are. Clipping and empty rectangles count as well. That is 32 full frames of 3840x2160,
/// or 16 of the largest desktop.
const MAX_GRAPHICS_PIXELS: usize = 256 * 1024 * 1024;

/// The most pixels of finished frames the compositor holds, by its own limit of 256 MiB.
const MAX_FINISHED_PIXELS: usize = 64 * 1024 * 1024;

/// The longest edge of a surface. The compositor ignores a longer one, but the client still
/// takes note of its size.
const MAX_SURFACE_EDGE: u16 = 16_384;

/// The most band columns and subcodec regions in one ClearCodec bitmap. The decoder lists all of
/// them first, at up to about 70 bytes each. Bands 8 pixels high cover the largest desktop with
/// as many columns.
const MAX_CLEARCODEC_PARTS: usize = 2 * 1024 * 1024;

/// The most runs in one ClearCodec layer or region, which the decoder also lists first: one for
/// each pixel of the largest desktop.
const MAX_CLEARCODEC_RUNS: usize = MAX_FRAME_BYTES / 4;

/// The most RemoteFX Progressive tiles kept for all surfaces together, about 60 KiB each, and
/// the most one update may paint, 16 KiB each. The largest desktop has 4,096.
const MAX_PROGRESSIVE_TILES: usize = 8_192;

/// The most blocks and tiles in one RemoteFX Progressive update, painted or not. Classic
/// RemoteFX has the same limit on tiles in its decoder.
const MAX_PROGRESSIVE_BLOCKS: usize = 65_536;

/// The most changed regions waiting to be painted, next to the compositor's own limit on their
/// pixels.
const MAX_CHANGED_REGIONS: usize = 1024 * 1024;

/// Where the decoders stop clipping one RemoteFX update, classic or Progressive, and drop it. They
/// count the rectangles they go through.
const MAX_CLIPPING_VISITS: usize = 1 << 20;

/// What each of those counts for: going through a rectangle copies its 8 bytes and compares its
/// edges, which takes about as long as copying a few pixels.
const CLIPPING_VISIT_PIXELS: usize = 4;

const TILE_PIXELS: usize = TILE_DIM as usize * TILE_DIM as usize;

pub(super) struct LimitedGraphics {
    inner: GraphicsPipelineClient,
    decompressor: zgfx::Decompressor,
    /// For each surface id with RemoteFX Progressive tiles, the columns and rows they can lie
    /// in. The decoder keeps them until the id is deleted, also when a reset removes the
    /// surface or the id is used again for one of another size.
    tiles: BTreeMap<u16, (u16, u16)>,
    /// How many tiles that makes for all ids together.
    kept_tiles: usize,
    /// The size of the bitmap in each cache slot. The slot can also be empty.
    cached: BTreeMap<u16, (u16, u16)>,
    /// Pixels drawn by the current message.
    pixels: usize,
    /// Whether a message was handled since the last [`Self::take_handled`].
    handled: bool,
    /// Counts the regions changed by the command being handled.
    regions: Arc<AtomicUsize>,
    /// Regions changed in the unfinished frame.
    frame_regions: usize,
    /// Regions of finished frames that are not in the image yet.
    ready_regions: usize,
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
            kept_tiles: 0,
            cached: BTreeMap::new(),
            pixels: 0,
            handled: false,
            regions,
            frame_regions: 0,
            ready_regions: 0,
        }
    }

    /// Bring `image` up to date with the finished frames, as [`ironrdp_session::ActiveStage`]
    /// does for a [`GraphicsPipelineClient`] of its own. Returns whether a reset cleared it.
    pub(super) fn composite(
        &mut self,
        image: &mut DecodedImage,
        outputs: &mut Vec<ActiveStageOutput>,
    ) -> SessionResult<bool> {
        let done = composite_graphics_pipeline(&mut self.inner, image)?;
        self.ready_regions = 0;
        outputs.extend(done.region.map(ActiveStageOutput::GraphicsUpdate));
        Ok(done.reset)
    }

    /// Whether a message was handled since this was last asked.
    pub(super) const fn take_handled(&mut self) -> bool {
        std::mem::replace(&mut self.handled, false)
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
        let pixels = match pdu {
            GfxPdu::ResetGraphics(reset) => {
                let width = u16::try_from(reset.width).unwrap_or(u16::MAX);
                let height = u16::try_from(reset.height).unwrap_or(u16::MAX);
                check_desktop_size(width, height)
                    .map_err(|error| pdu_other_err!("graphics reset", source: error))?;
                // It drops the finished frames, which makes room to copy as many again.
                MAX_FINISHED_PIXELS
            }
            GfxPdu::CreateSurface(create) => {
                if create.width.max(create.height) > MAX_SURFACE_EDGE {
                    return Err(pdu_other_err!("target created too large a surface"));
                }
                area((create.width, create.height))
            }
            // The decoder goes through all tiles it keeps.
            GfxPdu::DeleteSurface(_) => self.kept_tiles * 16,
            GfxPdu::SolidFill(fill) => {
                let surface = self.surface_size(fill.surface_id);
                total(
                    fill.rectangles
                        .iter()
                        .map(|rectangle| drawn(clip_rectangle(rectangle, surface))),
                )
            }
            GfxPdu::SurfaceToSurface(copy) => {
                let source = self.surface_size(copy.source_surface_id);
                let bitmap = clip_rectangle(&copy.source_rectangle, source);
                let destination = self.surface_size(copy.destination_surface_id);
                drawn(bitmap).saturating_add(copies_area(
                    bitmap,
                    &copy.destination_points,
                    destination,
                ))
            }
            GfxPdu::SurfaceToCache(copy) => self.reserve_slot(copy)?,
            GfxPdu::CacheToSurface(copy) => {
                let bitmap = self.cached.get(&copy.cache_slot).copied();
                let destination = self.surface_size(copy.surface_id);
                copies_area(
                    bitmap.unwrap_or_default(),
                    &copy.destination_points,
                    destination,
                )
            }
            GfxPdu::EvictCacheEntry(evict) => {
                self.cached.remove(&evict.cache_slot);
                0
            }
            GfxPdu::WireToSurface1(update) => {
                check_bitmap(update, self.surface_size(update.surface_id))?
            }
            GfxPdu::WireToSurface2(update) => {
                // Without the surface the session ends anyway.
                let Some(surface) = self.inner.get_surface(update.surface_id) else {
                    return Ok(());
                };
                let size = (surface.width, surface.height);
                let pixels = check_progressive_update(&update.bitmap_data, size)?;
                self.reserve_tiles(update.surface_id, size)?;
                pixels
            }
            _ => 0,
        };
        self.pixels = self.pixels.saturating_add(pixels);
        if self.pixels > MAX_GRAPHICS_PIXELS {
            return Err(pdu_other_err!(
                "target draws too many pixels in one graphics message"
            ));
        }
        Ok(())
    }

    /// Nothing is drawn on a surface that doesn't exist, so it counts as empty.
    fn surface_size(&self, surface_id: u16) -> (u16, u16) {
        self.inner
            .get_surface(surface_id)
            .map_or((0, 0), |surface| (surface.width, surface.height))
    }

    /// Notes the size of a bitmap about to be cached, and returns the pixels it counts for.
    fn reserve_slot(&mut self, copy: &SurfaceToCachePdu) -> PduResult<usize> {
        let surface = self.surface_size(copy.surface_id);
        let bitmap = clip_rectangle(&copy.source_rectangle, surface);
        // An empty bitmap leaves the slot as it is.
        if area(bitmap) > 0 {
            // So does a surface the compositor had no room for. The slot is emptied first, so
            // that it never holds a larger bitmap than the one noted.
            let cache_slot = copy.cache_slot;
            self.apply(&GfxPdu::EvictCacheEntry(EvictCacheEntryPdu { cache_slot }))?;
            self.cached.insert(cache_slot, bitmap);
        }
        Ok(drawn(bitmap))
    }

    /// Counts the tiles the decoder may keep for a surface of this size, and makes it drop
    /// those of surfaces that no longer exist if there are too many.
    fn reserve_tiles(&mut self, surface_id: u16, (width, height): (u16, u16)) -> PduResult<()> {
        let kept = self.tiles.entry(surface_id).or_default();
        let before = area(*kept);
        kept.0 = kept.0.max(width.div_ceil(TILE_DIM));
        kept.1 = kept.1.max(height.div_ceil(TILE_DIM));
        self.kept_tiles += area(*kept) - before;
        if self.kept_tiles <= MAX_PROGRESSIVE_TILES {
            return Ok(());
        }
        let gone: Vec<u16> = self
            .tiles
            .keys()
            .copied()
            .filter(|id| self.inner.get_surface(*id).is_none())
            .collect();
        for surface_id in gone {
            self.apply(&GfxPdu::DeleteSurface(DeleteSurfacePdu { surface_id }))?;
            self.forget_tiles(surface_id);
        }
        if self.kept_tiles > MAX_PROGRESSIVE_TILES {
            return Err(pdu_other_err!(
                "target uses too many RemoteFX Progressive tiles"
            ));
        }
        Ok(())
    }

    fn forget_tiles(&mut self, surface_id: u16) {
        if let Some(tiles) = self.tiles.remove(&surface_id) {
            self.kept_tiles -= area(tiles);
        }
    }

    /// Hands `inner` a command of our own, one that has no answer.
    fn apply(&mut self, pdu: &GfxPdu) -> PduResult<()> {
        let bytes = encode_vec(pdu).map_err(|error| encode_err!(error))?;
        self.inner.process(0, &zgfx::wrap_uncompressed(&bytes))?;
        Ok(())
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
        self.pixels = 0;
        self.handled = true;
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
                self.forget_tiles(surface_id);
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

fn area((width, height): (u16, u16)) -> usize {
    usize::from(width) * usize::from(height)
}

/// The pixels it counts for to draw or copy a rectangle: at least one in each row, which the
/// compositor goes through also when it is empty, and at least one in all.
fn drawn((width, height): (u16, u16)) -> usize {
    area((width.max(1), height)).max(1)
}

fn total(pixels: impl Iterator<Item = usize>) -> usize {
    pixels.fold(0, usize::saturating_add)
}

/// An invalid rectangle counts as empty: the decoder refuses it.
const fn rectangle_size(rectangle: &ExclusiveRectangle) -> (u16, u16) {
    (
        rectangle.right.saturating_sub(rectangle.left),
        rectangle.bottom.saturating_sub(rectangle.top),
    )
}

/// The size of the part of a bitmap placed at `x`, `y` that lies on the surface.
fn clip((width, height): (u16, u16), (x, y): (u16, u16), surface: (u16, u16)) -> (u16, u16) {
    (
        width.min(surface.0.saturating_sub(x)),
        height.min(surface.1.saturating_sub(y)),
    )
}

fn clip_rectangle(rectangle: &ExclusiveRectangle, surface: (u16, u16)) -> (u16, u16) {
    let position = (rectangle.left, rectangle.top);
    clip(rectangle_size(rectangle), position, surface)
}

/// The pixels it takes to draw a bitmap at each of `points`.
fn copies_area(bitmap: (u16, u16), points: &[Point], surface: (u16, u16)) -> usize {
    total(
        points
            .iter()
            .map(|point| drawn(clip(bitmap, (point.x, point.y), surface))),
    )
}

/// Returns the pixels it takes to draw a bitmap on a surface of this size. Fails if it goes over a
/// limit of its own.
fn check_bitmap(update: &WireToSurface1Pdu, surface: (u16, u16)) -> PduResult<usize> {
    let destination = &update.destination_rectangle;
    // The decoders draw it whole before it is clipped to the surface.
    let pixels = drawn(rectangle_size(destination));
    if pixels > MAX_FRAME_BYTES / 4 {
        return Err(pdu_other_err!(
            "target sent a graphics update larger than the largest desktop"
        ));
    }
    let layers = match update.codec_id {
        Codec1Type::ClearCodec => check_clearcodec(&update.bitmap_data)?,
        // The rectangle doesn't limit how often a tile is repeated. A message that can't be
        // parsed is dropped before a tile is decoded.
        Codec1Type::RemoteFx => rfx::MessageDecoder::new()
            .parse(&update.bitmap_data)
            .map_or(0, |message| {
                message.tile_count() * TILE_PIXELS
                    + remotefx_clipping_visits(&message, destination, surface)
                        * CLIPPING_VISIT_PIXELS
            }),
        _ => 0,
    };
    Ok(pixels.saturating_add(layers))
}

/// Adds to `visits` the rectangles the decoder goes through to clip `tiles` to `rectangles`, up to
/// [`MAX_CLIPPING_VISITS`], where it stops as well.
///
/// It merges the rectangles one at a time, going through those it has so far, and then goes through
/// the merged ones for each tile. Rectangles that cross are split, so there can be more of them
/// afterwards. That is why this one merges them too.
fn add_clipping_visits(
    mut visits: usize,
    rectangles: impl Iterator<Item = InclusiveRectangle>,
    tiles: usize,
) -> usize {
    let mut region = Region::new();
    for rectangle in rectangles {
        visits += region.rectangles.len() + 1;
        if visits >= MAX_CLIPPING_VISITS {
            return MAX_CLIPPING_VISITS;
        }
        region.union_rectangle(rectangle);
    }
    tiles
        .saturating_mul(region.rectangles.len().max(1))
        .saturating_add(visits)
        .min(MAX_CLIPPING_VISITS)
}

/// The part of a rectangle of a region, placed relative to `left`, `top`, that lies before `right`
/// and `bottom`. The decoders leave out one that has none.
fn clip_region_rectangle(
    rectangle: &RfxRectangle,
    (left, top): (u16, u16),
    (right, bottom): (u16, u16),
) -> Option<InclusiveRectangle> {
    let left = left.saturating_add(rectangle.x);
    let top = top.saturating_add(rectangle.y);
    let right = left.saturating_add(rectangle.width).min(right);
    let bottom = top.saturating_add(rectangle.height).min(bottom);
    (left < right && top < bottom).then(|| InclusiveRectangle {
        left,
        top,
        right: right - 1,
        bottom: bottom - 1,
    })
}

/// The rectangles the decoder goes through to clip the tiles of a classic RemoteFX bitmap.
fn remotefx_clipping_visits(
    message: &rfx::Message<'_>,
    destination: &ExclusiveRectangle,
    surface: (u16, u16),
) -> usize {
    let origin = (destination.left, destination.top);
    let end = (
        destination.right.min(surface.0),
        destination.bottom.min(surface.1),
    );
    // A frame without rectangles covers the whole destination.
    let whole = [RfxRectangle {
        x: 0,
        y: 0,
        width: u16::MAX,
        height: u16::MAX,
    }];
    message.frames.iter().fold(0, |visits, frame| {
        let rectangles = if frame.rectangles.is_empty() {
            whole.as_slice()
        } else {
            &frame.rectangles
        };
        let clipped = rectangles
            .iter()
            .filter_map(|rectangle| clip_region_rectangle(rectangle, origin, end));
        add_clipping_visits(visits, clipped, frame.tile_set.tiles.len())
    })
}

/// Returns the pixels that the bands and the subcodec regions of a ClearCodec bitmap draw, on
/// top of its rectangle. They can cover each other any number of times. Fails if the lists the
/// decoder makes of them would be too long.
///
/// The walk is that of the decoder, without keeping anything. Where this one can't go on, the
/// decoder can't either, and drops the update.
fn check_clearcodec(data: &[u8]) -> PduResult<usize> {
    let Ok(stream) = ClearCodecBitmapStream::decode(&mut ReadCursor::new(data)) else {
        return Ok(0);
    };
    let Some(layers) = stream.composite else {
        return Ok(0);
    };
    let mut parts = band_columns(layers.bands_data);
    // A column from the cache can be as high as any band, whatever band it is used in.
    let mut pixels = parts.saturating_mul(usize::from(MAX_BAND_HEIGHT));
    // A run takes at least four bytes here, and two in a region.
    let mut runs = layers.residual_data.len() / 4;

    let mut rest = layers.subcodec_data;
    while let Some((header, after)) = rest.split_first_chunk() {
        let [_, _, _, _, w0, w1, h0, h1, n0, n1, n2, n3, codec]: [u8; 13] = *header;
        let size = (u16::from_le_bytes([w0, w1]), u16::from_le_bytes([h0, h1]));
        let Some((region, after)) = usize::try_from(u32::from_le_bytes([n0, n1, n2, n3]))
            .ok()
            .and_then(|length| after.split_at_checked(length))
        else {
            break;
        };
        parts += 1;
        pixels = pixels.saturating_add(drawn(size));
        if codec == SubcodecId::Rlex as u8 {
            runs = runs.max(region.len() / 2);
        }
        rest = after;
    }
    if parts > MAX_CLEARCODEC_PARTS || runs > MAX_CLEARCODEC_RUNS {
        return Err(pdu_other_err!(
            "target sent a ClearCodec bitmap of too many parts"
        ));
    }
    Ok(pixels)
}

/// The columns of all bands in a ClearCodec bands layer.
fn band_columns(data: &[u8]) -> usize {
    let mut columns: usize = 0;
    let mut rest = data;
    while let Some((header, after)) = rest.split_first_chunk() {
        let [l0, l1, r0, r1, _, _, _, _, _, _, _]: [u8; 11] = *header;
        let (left, right) = (u16::from_le_bytes([l0, l1]), u16::from_le_bytes([r0, r1]));
        let Some(width) = right.checked_sub(left) else {
            break;
        };
        rest = after;
        columns += usize::from(width) + 1;
        for _ in 0..=width {
            let Some((&[low, high], after)) = rest.split_first_chunk() else {
                return columns;
            };
            // What follows a column: nothing if it is cached, its position if a part of it is,
            // and otherwise three bytes for each pixel from `low` to `high`.
            let length = match high {
                0x80.. => 0,
                0x40.. => 1,
                _ => usize::from(high.saturating_sub(low)) * 3,
            };
            let Some(after) = after.get(length..) else {
                return columns;
            };
            rest = after;
        }
    }
    columns
}

/// Returns the pixels of the tiles a RemoteFX Progressive update decodes and paints, and what it
/// takes to clip them. Fails if it has too many blocks, or paints too many tiles. Each of its
/// regions is painted with every tile of the frame that it touches, and clips all of them. Earlier
/// updates can have sent those tiles, so all tiles of the surface count.
///
/// The walk is that of `decode_progressive_stream`, without keeping the blocks. Where this one
/// can't go on, the decoder can't either, and drops the update.
fn check_progressive_update(data: &[u8], (width, height): (u16, u16)) -> PduResult<usize> {
    let surface = RfxRectangle {
        x: 0,
        y: 0,
        width,
        height,
    };
    let surface_tiles = touched_tiles(&surface, width, height);
    let mut cursor = ReadCursor::new(data);
    let mut blocks: usize = 0;
    let mut decoded: usize = 0;
    let mut painted: usize = 0;
    let mut visits: usize = 0;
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
            decoded += region.tiles.len();
            painted += region
                .rects
                .iter()
                .map(|rectangle| touched_tiles(rectangle, width, height))
                .sum::<usize>()
                .min(surface_tiles);
            let clipped = region
                .rects
                .iter()
                .filter_map(|rectangle| clip_region_rectangle(rectangle, (0, 0), (width, height)));
            visits = add_clipping_visits(visits, clipped, surface_tiles);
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
    Ok((decoded + painted) * TILE_PIXELS + visits * CLIPPING_VISIT_PIXELS)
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
        CacheToSurfacePdu, Codec2Type, Color, CreateSurfacePdu, EndFramePdu, MapSurfaceToOutputPdu,
        PixelFormat, ResetGraphicsPdu, SolidFillPdu, StartFramePdu, SurfaceToSurfacePdu, Timestamp,
        WireToSurface2Pdu,
    };
    use ironrdp_graphics::zgfx::{CompressionMode, Compressor, compress_and_wrap_egfx};
    use ironrdp_pdu::codecs::clearcodec::{
        RgbRunSegment, decode_bands_layer, encode_residual_layer,
    };
    use ironrdp_pdu::codecs::rfx::progressive::{
        ComponentCodecQuant, ProgressiveBlock, ProgressiveContextPdu, ProgressiveFrameBeginPdu,
        ProgressiveFrameEndPdu, ProgressiveSyncPdu, ProgressiveTile, TileSimple,
        encode_progressive_stream,
    };
    use ironrdp_pdu::codecs::rfx::{
        Block, CodecChannel, EntropyAlgorithm, FrameBeginPdu, FrameEndPdu, Quant, RegionPdu, Tile,
        TileSetPdu,
    };

    use super::*;
    use crate::client::limits::tests::Session;

    /// The size of a surface of 128x32 tiles, half of those that may be kept.
    const HALF: (u16, u16) = (8192, 2048);

    const EMPTY_TILE: TileSimple<'_> = TileSimple {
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
    };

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

    fn delete(surface_id: u16) -> GfxPdu {
        GfxPdu::DeleteSurface(DeleteSurfacePdu { surface_id })
    }

    fn points(points: &[(u16, u16)]) -> Vec<Point> {
        points.iter().map(|&(x, y)| Point { x, y }).collect()
    }

    fn copy(from: u16, source: ExclusiveRectangle, to: u16, at: &[(u16, u16)]) -> GfxPdu {
        GfxPdu::SurfaceToSurface(SurfaceToSurfacePdu {
            source_surface_id: from,
            destination_surface_id: to,
            source_rectangle: source,
            destination_points: points(at),
        })
    }

    fn cache(surface_id: u16, source_rectangle: ExclusiveRectangle, cache_slot: u16) -> GfxPdu {
        GfxPdu::SurfaceToCache(SurfaceToCachePdu {
            surface_id,
            cache_key: 1,
            cache_slot,
            source_rectangle,
        })
    }

    fn paste(cache_slot: u16, surface_id: u16, at: &[(u16, u16)]) -> GfxPdu {
        GfxPdu::CacheToSurface(CacheToSurfacePdu {
            cache_slot,
            surface_id,
            destination_points: points(at),
        })
    }

    fn evict(cache_slot: u16) -> GfxPdu {
        GfxPdu::EvictCacheEntry(EvictCacheEntryPdu { cache_slot })
    }

    /// A ClearCodec bitmap with these layers.
    fn clearcodec(residual: &[u8], bands: &[u8], subcodec: &[u8]) -> Vec<u8> {
        let mut data = vec![0, 0];
        for layer in [residual, bands, subcodec] {
            data.extend(u32::try_from(layer.len()).unwrap().to_le_bytes());
        }
        data.extend([residual, bands, subcodec].concat());
        data
    }

    /// A band 8 pixels high that ends at column `last`, with `columns` as its data.
    fn band(last: u16, columns: &[u8]) -> Vec<u8> {
        let mut data = vec![0, 0];
        data.extend(last.to_le_bytes());
        data.extend([0, 0, 7, 0, 0, 0, 0]);
        data.extend_from_slice(columns);
        data
    }

    /// `count` columns, a multiple of 65,536, all of them from the cache.
    fn bands(count: usize) -> Vec<u8> {
        band(u16::MAX, &[0, 0x80].repeat(65_536)).repeat(count / 65_536)
    }

    /// A subcodec region.
    fn part((width, height): (u16, u16), codec: SubcodecId, data: &[u8]) -> Vec<u8> {
        let mut region = vec![0; 4];
        region.extend(width.to_le_bytes());
        region.extend(height.to_le_bytes());
        region.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        region.push(codec as u8);
        region.extend_from_slice(data);
        region
    }

    /// A classic RemoteFX bitmap of `frames` with these rectangles and `tiles` each, all in the
    /// same place.
    fn remotefx(frames: usize, rectangles: &[RfxRectangle], tiles: usize) -> Vec<u8> {
        let tile = Tile {
            y_quant_index: 0,
            cb_quant_index: 0,
            cr_quant_index: 0,
            x: 0,
            y: 0,
            y_data: &[],
            cb_data: &[],
            cr_data: &[],
        };
        [
            CodecChannel::FrameBegin(FrameBeginPdu {
                index: 0,
                number_of_regions: 1,
            }),
            CodecChannel::Region(RegionPdu {
                rectangles: rectangles.to_vec(),
            }),
            CodecChannel::TileSet(TileSetPdu {
                entropy_algorithm: EntropyAlgorithm::Rlgr3,
                quants: vec![Quant::default()],
                tiles: vec![tile; tiles],
            }),
            CodecChannel::FrameEnd(FrameEndPdu),
        ]
        .into_iter()
        .flat_map(|block| encode_vec(&Block::CodecChannel(block)).unwrap())
        .collect::<Vec<_>>()
        .repeat(frames)
    }

    /// What the last message counted for.
    fn pixels(session: &Session) -> usize {
        let graphics = session.stage.get_dvc::<LimitedGraphics>().unwrap();
        graphics.processor().pixels
    }

    /// How many times `check` lets one command through in a message.
    fn allowed(session: &mut Session, pdu: &GfxPdu) -> usize {
        let mut graphics = session.stage.get_dvc_mut::<LimitedGraphics>().unwrap();
        let graphics = graphics.processor_mut();
        graphics.pixels = 0;
        (0..MAX_GRAPHICS_PDUS)
            .take_while(|_| graphics.check(pdu).is_ok())
            .count()
    }

    fn at((x, y): (u16, u16), (width, height): (u16, u16)) -> RfxRectangle {
        RfxRectangle {
            x,
            y,
            width,
            height,
        }
    }

    /// `rows` of 32 rectangles that don't touch each other.
    fn grid(rows: u16) -> Vec<RfxRectangle> {
        (0..rows * 32)
            .map(|i| at((i % 32 * 4, i / 32 * 4), (2, 2)))
            .collect()
    }

    /// What `check` counts for one command.
    fn cost(session: &mut Session, pdu: &GfxPdu) -> usize {
        let mut graphics = session.stage.get_dvc_mut::<LimitedGraphics>().unwrap();
        let graphics = graphics.processor_mut();
        graphics.pixels = 0;
        graphics.check(pdu).unwrap();
        graphics.pixels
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
        let graphics = graphics.processor_mut();
        assert_eq!(graphics.tiles.keys().collect::<Vec<_>>(), [&3]);
        assert_eq!(graphics.kept_tiles, MAX_PROGRESSIVE_TILES / 2);

        session.graphics(&[delete(3)]).unwrap();
        let mut graphics = session.stage.get_dvc_mut::<LimitedGraphics>().unwrap();
        assert_eq!(graphics.processor_mut().kept_tiles, 0);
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
        let tile = ProgressiveTile::Simple(EMPTY_TILE);
        let tiles = region(
            vec![at((64, 0), (8, 8))],
            vec![tile; MAX_PROGRESSIVE_BLOCKS - 1],
        );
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
    fn commands_count_the_pixels_they_draw() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(2, (80, 40))]).unwrap();
        // Two tiles are kept for this one.
        use_tiles(&mut session, 1, (100, 50)).unwrap();
        // The part of it that lies on surface 1 is 10x10.
        let corner = || rectangle(90, 40, 120, 60);

        let fills = fill(vec![
            corner(),
            rectangle(0, 0, 10, 10),
            rectangle(100, 0, 110, 10),
        ]);
        let places = [(0, 0), (75, 35), (80, 0)];
        let column = [0, 0x80];
        let clear = clearcodec(
            &[],
            &band(2, &column.repeat(3)),
            &part((5, 6), SubcodecId::Raw, &[]),
        );
        let small = || rectangle(0, 0, 8, 8);
        let tile_regions = repaint(1, 3, &[area((100, 50))]);
        for (name, pdu, pixels) in [
            ("reset", reset(64, 64), MAX_FINISHED_PIXELS),
            ("create", create(3, (10, 20)), 200),
            ("delete", delete(1), 2 * 16),
            ("fill", fills, 100 + 100 + 10),
            ("copy", copy(1, corner(), 2, &places), 100 + 100 + 25 + 10),
            ("no source", copy(9, corner(), 2, &places), 1 + 3),
            ("no destination", copy(1, corner(), 9, &places), 100 + 3),
            ("empty slot", paste(4, 2, &places), 3),
            ("cache", cache(1, corner(), 4), 100),
            ("paste", paste(4, 2, &places), 100 + 25 + 10),
            ("cache nothing", cache(1, rectangle(100, 0, 110, 10), 4), 10),
            ("paste again", paste(4, 2, &places), 100 + 25 + 10),
            ("evict", evict(4), 0),
            ("evicted slot", paste(4, 2, &places), 3),
            (
                "plain",
                bitmap(Codec1Type::Uncompressed, small(), vec![]),
                64,
            ),
            (
                "ClearCodec",
                bitmap(Codec1Type::ClearCodec, small(), clear),
                64 + 3 * 52 + 30,
            ),
            (
                "RemoteFX",
                bitmap(Codec1Type::RemoteFx, small(), remotefx(2, &[], 3)),
                64 + 6 * 4096 + 2 * (1 + 3) * 4,
            ),
            ("Progressive", tile_regions, 3 * (2 * 4096 + (1 + 2) * 4)),
            ("end of frame", end_frame(1), 0),
        ] {
            assert_eq!(cost(&mut session, &pdu), pixels, "{name}");
        }
    }

    #[test]
    fn decoded_progressive_tiles_count_as_well() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (64, 64))]).unwrap();
        let tile = ProgressiveTile::Simple(EMPTY_TILE);
        let update = progressive(1, &[region(vec![area((64, 64))], vec![tile; 5])]);
        assert_eq!(cost(&mut session, &update), (5 + 1) * 4096 + (1 + 1) * 4);
    }

    /// Region rectangles for 128x64 pixels, or two tiles, and how many the decoder goes through to
    /// merge them and to clip one tile.
    fn regions() -> Vec<(&'static str, Vec<RfxRectangle>, usize, usize)> {
        let columns = [0, 16, 32].map(|x| at((x, 0), (8, 64)));
        let rows = [8, 24, 40].map(|y| at((0, y), (40, 8)));
        vec![
            ("one", vec![at((0, 0), (64, 64))], 1, 1),
            (
                "apart",
                vec![at((0, 0), (8, 8)), at((16, 0), (8, 8)), at((0, 16), (8, 8))],
                1 + 2 + 3,
                3,
            ),
            ("the same", vec![at((0, 0), (8, 8)); 3], 1 + 2 + 2, 1),
            (
                "outside",
                vec![at((128, 0), (8, 8)), at((0, 64), (8, 8))],
                0,
                1,
            ),
            ("empty", vec![at((0, 0), (0, 8)), at((0, 0), (8, 0))], 0, 1),
            // Every row splits the columns once more.
            (
                "crossing",
                [columns, rows].concat(),
                1 + 2 + 3 + 4 + 8 + 12,
                4 * 3 + 3,
            ),
        ]
    }

    #[test]
    fn clipping_a_progressive_update_counts() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (128, 64))]).unwrap();
        for (name, rects, merge, clip) in regions() {
            let painted: usize = rects
                .iter()
                .map(|rectangle| touched_tiles(rectangle, 128, 64))
                .sum::<usize>()
                .min(2);
            for count in [1, 3] {
                assert_eq!(
                    cost(&mut session, &repaint(1, count, &rects)),
                    usize::from(count) * (painted * 4096 + (merge + 2 * clip) * 4),
                    "{name}"
                );
            }
        }
        // The decoder refuses a region without rectangles.
        assert_eq!(cost(&mut session, &repaint(1, 1, &[])), 0);
    }

    #[test]
    fn clipping_tiles_of_an_earlier_update_counts() {
        let mut session = Session::with_graphics();
        let tile = |x_idx| {
            ProgressiveTile::Simple(TileSimple {
                x_idx,
                ..EMPTY_TILE
            })
        };
        let tiles = progressive(
            1,
            &[region(vec![at((128, 0), (8, 8))], vec![tile(0), tile(1)])],
        );
        let rects = [at((0, 0), (8, 8)), at((16, 0), (8, 8))];
        session
            .graphics(&[
                create(1, (128, 64)),
                start_frame(1),
                tiles,
                repaint(1, 1, &rects),
            ])
            .unwrap();
        assert_eq!(
            pixels(&session),
            128 * 64 + (2 * 4096 + 2 * 4) + (2 * 4096 + (1 + 2 + 2 * 2) * 4)
        );
    }

    #[test]
    fn clipping_a_remotefx_bitmap_counts() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (138, 74))]).unwrap();
        for (name, rects, merge, clip) in regions() {
            for (frames, tiles) in [(1, 0), (1, 3), (2, 3)] {
                // Rectangles are relative to the destination, which ends where the surface does.
                let update = bitmap(
                    Codec1Type::RemoteFx,
                    rectangle(10, 10, 148, 74),
                    remotefx(frames, &rects, tiles),
                );
                assert_eq!(
                    cost(&mut session, &update),
                    138 * 64 + frames * (tiles * 4096 + (merge + tiles * clip) * 4),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn clipping_counts_up_to_where_the_decoder_stops() {
        const MOST: usize = 4 * 1024 * 1024;
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (128, 256))]).unwrap();
        let rects = grid(48);
        // Merging takes 1536 * 1537 / 2 visits, which is over the limit.
        let update = repaint(1, 2, &rects);
        assert_eq!(cost(&mut session, &update), 2 * 8 * 4096 + MOST);
        let update = bitmap(
            Codec1Type::RemoteFx,
            rectangle(0, 0, 128, 256),
            remotefx(2, &rects, 1),
        );
        assert_eq!(cost(&mut session, &update), 128 * 256 + 2 * 4096 + MOST);
        // One region merged within the limit, and its tiles going over it.
        let update = bitmap(
            Codec1Type::RemoteFx,
            rectangle(0, 0, 128, 256),
            remotefx(1, &grid(32), 512),
        );
        assert_eq!(cost(&mut session, &update), 128 * 256 + 512 * 4096 + MOST);
    }

    #[test]
    fn the_clipping_in_one_message_is_limited() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, HALF)]).unwrap();
        // 256 regions times 4,096 tiles is the most one update counts for.
        let update = repaint(1, 256, &[at((8192, 0), (8, 8))]);
        assert_eq!(allowed(&mut session, &update), 64);
        assert_refused(session.graphics(&vec![update; 65]), "draws too many pixels");
        // Without the clipping it would be 127.
        let update = bitmap(
            Codec1Type::RemoteFx,
            rectangle(0, 0, 128, 128),
            remotefx(1, &grid(32), 512),
        );
        assert_eq!(allowed(&mut session, &update), 42);
    }

    #[test]
    fn empty_rectangles_count_their_rows() {
        let mut session = Session::with_graphics();
        session
            .graphics(&[create(1, (64, 50)), create(2, (64, 40))])
            .unwrap();
        let thin = || rectangle(5, 0, 5, 60);
        let fills = fill(vec![
            thin(),
            rectangle(5, 0, 9, 0),
            rectangle(9, 9, 5, 5),
            rectangle(64, 20, 70, 60),
        ]);
        let subcodec = part((0, 7), SubcodecId::Raw, &[]).repeat(2);
        for (name, pdu, pixels) in [
            ("fill", fills, 50 + 1 + 1 + 30),
            ("copy", copy(1, thin(), 2, &[(0, 0), (0, 30)]), 50 + 40 + 10),
            ("copy to nowhere", copy(1, thin(), 2, &[]), 50),
            ("cache", cache(1, thin(), 4), 50),
            ("paste", paste(4, 2, &[(0, 0), (0, 30)]), 2),
            // The surface doesn't limit this one.
            ("Planar", bitmap(Codec1Type::Planar, thin(), vec![]), 60),
            (
                "no pixels",
                bitmap(Codec1Type::Planar, rectangle(5, 5, 5, 5), vec![]),
                1,
            ),
            (
                "ClearCodec",
                bitmap(
                    Codec1Type::ClearCodec,
                    rectangle(0, 0, 8, 8),
                    clearcodec(&[], &[], &subcodec),
                ),
                64 + 2 * 7,
            ),
        ] {
            assert_eq!(cost(&mut session, &pdu), pixels, "{name}");
        }
    }

    #[test]
    fn the_empty_rectangles_in_one_message_are_limited() {
        const ROWS: u16 = 16_384;
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (64, ROWS))]).unwrap();
        let thin = || rectangle(5, 0, 5, ROWS);
        for (name, pdu, most) in [
            ("fill", fill(vec![thin()]), 16_384),
            ("copy", copy(1, thin(), 1, &[(0, 0)]), 8_192),
            ("cache", cache(1, thin(), 4), 16_384),
            ("Planar", bitmap(Codec1Type::Planar, thin(), vec![]), 16_384),
        ] {
            assert_eq!(allowed(&mut session, &pdu), most, "{name}");
        }
        assert_refused(
            session.graphics(&[fill(vec![thin(); 16_385])]),
            "draws too many pixels",
        );
    }

    #[test]
    fn the_pixels_one_message_draws_are_limited() {
        let mut session = Session::with_graphics();
        let surfaces = |count| (0..count).map(|id| create(id, HALF)).collect::<Vec<_>>();
        // Every message has the whole allowance, whatever was counted before.
        for _ in 0..2 {
            let mut graphics = session.stage.get_dvc_mut::<LimitedGraphics>().unwrap();
            graphics.processor_mut().pixels = MAX_GRAPHICS_PIXELS;
            session.graphics(&surfaces(16)).unwrap();
        }
        assert_refused(session.graphics(&surfaces(17)), "draws too many pixels");
    }

    #[test]
    fn the_pixels_of_one_command_are_limited() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (16384, 4096))]).unwrap();
        let whole = rectangle(0, 0, 16384, 4096);
        assert_refused(
            session.graphics(&[fill(vec![whole; 5])]),
            "draws too many pixels",
        );
    }

    #[test]
    fn the_edges_of_a_surface_are_limited() {
        let send = |size| Session::with_graphics().graphics(&[create(1, size)]);
        for size in [(16384, 1), (1, 16384)] {
            send(size).unwrap();
        }
        for size in [(16385, 1), (1, 16385)] {
            assert_refused(send(size), "too large a surface");
        }
    }

    #[test]
    fn a_cache_slot_never_holds_more_than_was_noted() {
        let mut session = Session::with_graphics();
        let filled = rectangle(0, 0, 8, 8);
        session
            .graphics(&[
                reset(64, 64),
                create(1, (64, 64)),
                map(1, 0, 0),
                fill(vec![filled.clone()]),
                cache(1, filled, 5),
                paste(5, 1, &[(16, 16)]),
                end_frame(1),
            ])
            .unwrap();
        assert_eq!(rgb(&session, 16, 16), [1, 2, 3]);

        // There is no room for the second surface next to the first, so nothing is cached.
        session
            .graphics(&[
                create(2, (16384, 4096)),
                cache(2, rectangle(0, 0, 1, 1), 5),
                paste(5, 1, &[(32, 32)]),
                end_frame(2),
            ])
            .unwrap();
        assert_eq!(rgb(&session, 32, 32), [0, 0, 0]);
    }

    #[test]
    fn band_columns_are_counted_as_the_decoder_reads_them() {
        // From the cache, a part from the cache, and two or no pixels of its own.
        let columns = [
            &[1, 0x80][..],
            &[1, 0x40, 3],
            &[1, 3, 9, 9, 9, 9, 9, 9],
            &[4, 4],
        ]
        .concat();
        let data = [band(3, &columns), band(0, &[0, 0x80]), band(3, &columns)].concat();
        let decoded = decode_bands_layer(&data).unwrap();
        assert_eq!(decoded.len(), 3);
        let columns: usize = decoded.iter().map(|band| band.vbars.len()).sum();
        assert_eq!(band_columns(&data), columns);
        // A cut layer is not read past its end.
        assert_eq!(band_columns(data.get(..data.len() - 1).unwrap()), columns);
    }

    #[test]
    fn the_parts_of_a_clearcodec_bitmap_are_limited() {
        let regions = |count| part((1, 1), SubcodecId::Raw, &[]).repeat(count);
        let check =
            |bands: &[u8], count| check_clearcodec(&clearcodec(&[], bands, &regions(count)));
        let whole = bands(MAX_CLEARCODEC_PARTS);
        let half = bands(MAX_CLEARCODEC_PARTS / 2);
        for (bands, fitting) in [
            (&whole[..], 0),
            (&[], MAX_CLEARCODEC_PARTS),
            (&half, MAX_CLEARCODEC_PARTS / 2),
        ] {
            check(bands, fitting).unwrap();
            assert_refused(
                check(bands, fitting + 1).map_err(Into::into),
                "of too many parts",
            );
        }
        let one_more = [whole, band(0, &[0, 0x80])].concat();
        let update = clearcodec(&[], &one_more, &[]);
        assert_refused(
            Session::with_graphics().graphics(&[bitmap(
                Codec1Type::ClearCodec,
                rectangle(0, 0, 8, 8),
                update,
            )]),
            "of too many parts",
        );
    }

    #[test]
    fn the_runs_of_a_clearcodec_layer_are_limited() {
        let residual = |length| check_clearcodec(&clearcodec(&vec![0; length], &[], &[]));
        let region = |codec, length| {
            check_clearcodec(&clearcodec(
                &[],
                &[],
                &part((1, 1), codec, &vec![0; length]),
            ))
        };
        residual(MAX_CLEARCODEC_RUNS * 4).unwrap();
        region(SubcodecId::Rlex, MAX_CLEARCODEC_RUNS * 2).unwrap();
        // Only the runs are listed, not pixels as they are.
        region(SubcodecId::Raw, MAX_CLEARCODEC_RUNS * 2 + 2).unwrap();
        for result in [
            residual(MAX_CLEARCODEC_RUNS * 4 + 4),
            region(SubcodecId::Rlex, MAX_CLEARCODEC_RUNS * 2 + 2),
        ] {
            assert_refused(result.map_err(Into::into), "of too many parts");
        }
    }

    #[test]
    fn an_update_after_the_channel_closed_covers_the_whole_image() {
        let mut session = Session::with_graphics();
        session.graphics(&[reset(320, 200)]).unwrap();
        session.close_graphics();
        assert!(session.stage.get_dvc_mut::<LimitedGraphics>().is_none());

        let edges = |region: &InclusiveRectangle| (region.right, region.bottom);
        let outputs = session.bitmap_update().unwrap();
        let regions = updates(&outputs);
        assert_eq!(regions.iter().map(edges).collect::<Vec<_>>(), [(319, 199)]);
        let outputs = session.bitmap_update().unwrap();
        let regions = updates(&outputs);
        assert_eq!(regions.iter().map(edges).collect::<Vec<_>>(), [(3, 3)]);
    }

    #[test]
    fn an_ordinary_frame_of_a_large_desktop_uses_little_of_the_allowance() {
        const SIZE: (u16, u16) = (3840, 2160);
        let mut session = Session::with_graphics();
        session
            .graphics(&[reset(3840, 2160), create(1, SIZE), map(1, 0, 0)])
            .unwrap();

        let background = encode_residual_layer(&[RgbRunSegment {
            blue: 30,
            green: 20,
            red: 10,
            run_length: 3840 * 2160,
        }]);
        let icons: Vec<_> = (0..100)
            .map(|i| (i % 20 * 64, 1000 + i / 20 * 64))
            .collect();
        session
            .graphics(&[
                start_frame(1),
                bitmap(
                    Codec1Type::ClearCodec,
                    rectangle(0, 0, 3840, 2160),
                    clearcodec(&background, &[], &[]),
                ),
                fill(vec![rectangle(0, 100, 64, 164)]),
                // Scrolls by 20 lines.
                copy(1, rectangle(0, 20, 3840, 2160), 1, &[(0, 0)]),
                cache(1, rectangle(0, 80, 64, 144), 1),
                paste(1, 1, &icons),
                end_frame(1),
            ])
            .unwrap();
        assert_eq!(rgb(&session, 0, 0), [10, 20, 30]);
        assert_eq!(rgb(&session, 0, 79), [10, 20, 30]);
        assert_eq!(rgb(&session, 0, 80), [1, 2, 3]);
        assert_eq!(rgb(&session, 1279, 1319), [1, 2, 3]);
        assert_eq!(rgb(&session, 1280, 1319), [10, 20, 30]);
        let drawn = pixels(&session);
        assert!(drawn > 3840 * 2160);
        assert!(drawn < MAX_GRAPHICS_PIXELS / 4);
    }

    #[test]
    fn a_message_of_many_ordinary_progressive_updates_is_drawn() {
        let mut session = Session::with_graphics();
        session.graphics(&[create(1, (3840, 2160))]).unwrap();
        // Lines of text, of different lengths.
        let lines: Vec<_> = (0..50)
            .map(|i| at((i % 5 * 700, i / 5 * 200 + i), (60 + i * 4, 20)))
            .collect();
        let mut message = vec![start_frame(1)];
        message.extend((0..64).map(|_| repaint(1, 1, &lines)));
        message.push(end_frame(1));
        session.graphics(&message).unwrap();
        let drawn = pixels(&session);
        assert!(drawn < MAX_GRAPHICS_PIXELS / 4 * 3, "{drawn}");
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
