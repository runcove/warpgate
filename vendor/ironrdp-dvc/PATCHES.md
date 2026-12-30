Fork of `ironrdp-dvc` 0.10.0.

## Dynamic channel message size limit

`CompleteData` keeps a fragmented message until the length declared in its `DataFirst` PDU
(32-bit) is reached, up to 4 GiB per open dynamic channel, in the client as in the server
(GHSA-r86f-pgmf-4c7f). The fork adds `with_max_message_size` to `DrdynvcServer` and
`DrdynvcClient`. `CompleteData` applies the limit, for data from a tunnel as well:

- to the length a `DataFirst` / `DataFirstCompressed` declares, before the block is
  decompressed or kept;
- to the data of every `Data` / `DataCompressed`, together with what is kept already, after
  decompression. That covers a message sent as a single block, which declares no length. RDP
  8.0 Lite decompresses at most 8 KiB at a time, so that is the most it can go over.

`ironrdp-server` (vendored) sets the server's via `with_max_dynamic_channel_message_size`, and
Warpgate's RDP client sets the client's.

Upstream has the equivalent (#2430) past 0.10.0, where an oversized message closes only its
channel; here it fails `process` and ends the session. Drop this fork once a release carries it.

`Cargo.toml` is the published one plus `warnings = { level = "allow", priority = 1 }`
under `[lints.rust]`, so this vendored path dependency's warnings don't surface in
Warpgate's builds. That is not in `warpgate.patch` (which is source-only); re-apply it by
hand on re-vendor.
