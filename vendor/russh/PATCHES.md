Fork of `russh` 0.65.4.

The package is the crates.io release, unmodified apart from the changes below.
`LICENSE.txt` is the upstream repository's licence file at the commit the crate was published
from (see `.cargo_vcs_info.json`): the published package ships none.

## Manifest

`Cargo.toml` additionally sets `[lints.rust] warnings = { level = "allow", priority = 1 }`
so this vendored path dependency's warnings don't surface in Warpgate's builds. Re-apply it by
hand on re-vendor. `warpgate.patch` covers `src/` and `tests/` only: the key-format compat edit and the three tests below.

## Source: key-format compat edit and tests

russh 0.65.4 fixes the stall in [russh#789][1] itself: `Encrypted::close_from_peer` sends
`CHANNEL_CLOSE` and removes the channel with its pending data, and both `CHANNEL_CLOSE` handlers
(`server/encrypted.rs`, `client/encrypted.rs`) call it. That is the only code path; the fork's
earlier `close_by_peer` wrapper is gone, and outside the key-format edit below and test modules `src/` is upstream's.

Key-format compat edit: because of the pins below, `src/keys/format/pkcs8.rs` (three sites) and
`src/keys/format/mod.rs` (one) use the `rsa 0.10.0-rc.18` / `pkcs1 0.8.0-rc.4` names, exactly as
0.65.1 wrote them: `pkcs1::RsaPrivateKey` for `pkcs1::RsaPrivateKeyRef`, and
`rsa::RsaPrivateKey` for `rsa::PrivateKey`. Those two files are byte-identical to 0.65.1's.
Drop this edit when the tree moves to the released `rsa`.

Besides that edit, `warpgate.patch` carries three regression tests, so a re-vendor that
loses the fix shows up red:

- `src/session.rs`: `peer_close_drops_window_blocked_data_and_answers_at_once` and
  `peer_close_releases_a_close_deferred_behind_pending_data`, which call `close_from_peer` on a
  channel whose data is waiting for window, and on one whose own close was deferred behind it.
- `src/server/encrypted.rs`:
  `no_handler_callback_fires_for_a_channel_after_peer_close_with_queued_output`, which sends
  `CHANNEL_CLOSE` for a channel with queued output and then data, EOF and window-adjust packets
  for it, and checks no server `Handler` callback fires for that channel. Upstream's
  `peer_close_with_queued_output_ends_channel` covers the exec callback.

## Dependency pins

Upstream 0.65.4 asks for `rsa 0.10`, `pkcs1 0.8` and `ssh-key =0.7.0-rc.12`. `Cargo.toml` here
keeps `rsa = "=0.10.0-rc.18"`, `pkcs1 = "=0.8.0-rc.4"` and `ssh-key = "=0.7.0-rc.11"`, the
versions the rest of the tree uses: `picky`, `sspi` and `warpgate-protocol-mysql` pin
`rsa =0.10.0-rc.18`, and Cargo cannot satisfy both. Re-apply by hand on re-vendor and revisit
when those move to the released `rsa`. The lock resolves no new `rsa`, `pkcs1` or `ssh-key`
version for this bump. RUSTSEC-2023-0071 (rsa, Marvin timing) applies to the `rsa` versions the
tree already had; this change neither introduces nor fixes it.

What `ssh-key =0.7.0-rc.11` gives up against upstream's `rc.12`: rc.12 refuses an OpenSSH
certificate used as a CA key, and rc.11 does not. So upstream's
`deeply_nested_certificate_is_rejected` fails here at `nested_cert(2).is_err()`: under rc.11 a
certificate nested 2 to 8 deep parses, and from 9 deep it is refused, with no stack overflow at
any depth. Warpgate does not use OpenSSH certificate authentication, so it never hands russh a
certificate as a CA key. CI does not run the vendored crate's own tests; this failure shows only
when they are run by hand.

Drop the three tests once russh publishes a release that fixes [russh#806][3], the open upstream issue for the close path. The key-format edit stays until the tree moves to the released `rsa` (above).

[1]: https://github.com/Eugeny/russh/issues/789
[2]: https://github.com/Eugeny/russh/pull/790
[3]: https://github.com/Eugeny/russh/issues/806
