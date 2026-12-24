Fork of `russh` 0.67.1.

The package is the crates.io release, unmodified apart from the changes below.
`LICENSE.txt` is the upstream repository's licence file at the commit the crate was published
from (see `.cargo_vcs_info.json`): the published package ships none.

## Manifest

`Cargo.toml` additionally sets `[lints.rust] warnings = { level = "allow", priority = 1 }`
so this vendored path dependency's warnings don't surface in Warpgate's builds. Re-apply it by
hand on re-vendor. `warpgate.patch` covers `src/` and `tests/` only: the three tests below, and one upstream test
taken out.

The dependency requirements are upstream's. Earlier forks pinned `rsa`, `pkcs1` and `ssh-key`
to the release candidates the rest of the tree used; 0.66.2 and later need the released
`ssh-key` 0.7 and `ssh-encoding` 0.4, so the tree moved to the released `rsa` 0.10 and `pkcs1`
0.8 instead (see `vendor/picky` and `vendor/sspi`). That also dropped the key-format compat
edit in `src/keys/format/`, which only renamed types for the release candidates.

## Source: tests

russh fixes the stall in [russh#789][1] itself: `Encrypted::close_from_peer` sends
`CHANNEL_CLOSE` and removes the channel with its pending data, and both `CHANNEL_CLOSE` handlers
(`server/encrypted.rs`, `client/encrypted.rs`) call it. Outside test modules `src/` is upstream's.

`warpgate.patch` carries three regression tests, so a re-vendor that loses the fix shows up red:

- `src/session.rs`: `peer_close_drops_window_blocked_data_and_answers_at_once` and
  `peer_close_releases_a_close_deferred_behind_pending_data`, which call `close_from_peer` on a
  channel whose data is waiting for window, and on one whose own close was deferred behind it.
- `src/server/encrypted.rs`:
  `no_handler_callback_fires_for_a_channel_after_peer_close_with_queued_output`, which sends
  `CHANNEL_CLOSE` for a channel with queued output and then data, EOF and window-adjust packets
  for it, and checks no server `Handler` callback fires for that channel. Upstream's
  `peer_close_with_queued_output_ends_channel` covers the exec callback.

`warpgate.patch` also takes out upstream's `dh_exchange_timing` in `src/kex/dh/groups.rs`. It
is a timing benchmark marked `#[ignore]`, run by hand, and asserts nothing. The vendored-russh
check refuses any ignored test, so a test it can't run never passes as a green count.

Drop the three tests once russh publishes a release that fixes [russh#806][2], the open
upstream issue for the close path.

[1]: https://github.com/Eugeny/russh/issues/789
[2]: https://github.com/Eugeny/russh/issues/806
