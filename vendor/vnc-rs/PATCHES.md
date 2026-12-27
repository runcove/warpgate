Fork of `vnc-rs` 0.6.1.

## End-of-update event

The decoder emits `VncEvent::FramebufferUpdateEnd` after the last rectangle of each
`FramebufferUpdate` message (`src/client/connection.rs`, `src/event.rs`). Upstream reports
rectangles only, so a client cannot tell where an update ends and has no correct place to
send the next `FramebufferUpdateRequest`: requesting per rectangle leaves several requests
outstanding, which defeats the protocol's client-driven flow control
(warp-tech/warpgate#2945). Drop this change once upstream exposes an
equivalent event.

## Less unread input

`NETWORK_CHANNEL_SIZE` is 64 instead of 4096 (`src/client/connection.rs`). The network task
reads ahead of the decoder in pieces of up to 64 KiB, so while a slow viewer held up the
decoder, a target could make it keep 256 MiB. Now it is 4 MiB, and then the connection
itself is held up.

## Cut text that carries its owner

`X11Event::CopyText` takes `Bytes` instead of `String` (`src/event.rs`,
`src/client/messages.rs`), so a caller that counts the text's memory still does while it
waits in the input channel for a target that does not read. This adds the `bytes`
dependency to `Cargo.toml`.

`tests/` is not vendored, so the `[[test]]` target is removed from the published
`Cargo.toml`, which also gains `warnings = { level = "allow", priority = 1 }` under
`[lints.rust]` so this vendored path dependency's warnings don't surface in Warpgate's
builds. None of the changes to `Cargo.toml` is in `warpgate.patch` (which is
source-only); re-apply them by hand on re-vendor.
