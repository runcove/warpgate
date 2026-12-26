Fork of `russh` 0.67.1.

The package is the crates.io release, unmodified apart from the changes below.
`LICENSE.txt` is the upstream repository's licence file at the commit the crate was published
from (see `.cargo_vcs_info.json`): the published package ships none.

## Manifest

`Cargo.toml` additionally sets `[lints.rust] warnings = { level = "allow", priority = 1 }`
so this vendored path dependency's warnings don't surface in Warpgate's builds. Re-apply it by
hand on re-vendor. It also declares the `test_window_grant` test target (the package sets
`autotests = false`); re-add that by hand too. `warpgate.patch` covers `src/` and `tests/` only: the three tests below, one upstream test
taken out, and the flow-control edit.

The dependency requirements are upstream's: 0.66.2 and later need the released `ssh-key` 0.7 and
`ssh-encoding` 0.4, and the root lock resolves them next to the released `rsa` 0.10 and `pkcs1` 0.8.

## Source: tests

russh fixes the stall in [russh#789][1] itself: `Encrypted::close_from_peer` sends
`CHANNEL_CLOSE` and removes the channel with its pending data, and both `CHANNEL_CLOSE` handlers
(`server/encrypted.rs`, `client/encrypted.rs`) call it. Outside test modules and the flow-control edit below,
`src/` is upstream's.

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

## Source: per-channel flow control (`window_adjust_on_receipt`)

Upstream gives a client's channel window back as soon as the data is received
(`server/encrypted.rs`, `CHANNEL_DATA`), so a server that cannot take input as
fast as it arrives can only hold the client back by not reading the connection,
which stops every channel on it and hides a disconnect. Warpgate gives the
window back only once the target has taken the input. The edit:

- `server::Config::window_adjust_on_receipt` (default `true`, upstream's
  behaviour). When `false`, `CHANNEL_DATA` / `CHANNEL_EXTENDED_DATA` only use up
  the window (`Encrypted::consume_window` in `src/session.rs`, instead of
  `Encrypted::data_received`); nothing is sent back, and reads of the channel's
  `Channel` give nothing back either (the `reads_receiver` arm in
  `server/session.rs` skips `Encrypted::data_read`).
- `server::Handle::grant_window(channel, amount)` sends a `CHANNEL_WINDOW_ADJUST`
  for that much (`Msg::GrantWindow`, dispatched in `server/session.rs`;
  `Encrypted::grant_window`). It is synchronous and goes through the unbounded
  priority queue, which the session drains even while its own output waits for
  the client's window, so it can be called from a `Drop`.
- Tests: `window_comes_back_on_receipt_or_only_when_granted` in
  `server/encrypted.rs`, which is why `Session::dispatch_msg` is `pub(crate)`;
  and `reading_gives_no_window_back_without_window_adjust_on_receipt` in
  `tests/test_window_grant.rs`, which reads and then drops a server `Channel`
  over a real connection and checks the client's window grows only by what
  `grant_window` gives (the `reads_receiver` guard).

Keep this edit until upstream offers a way to defer window adjustment.

[1]: https://github.com/Eugeny/russh/issues/789
[2]: https://github.com/Eugeny/russh/issues/806
