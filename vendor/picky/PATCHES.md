Fork of `picky` 7.0.0-rc.25: manifest changes and one source line.

Upstream commit [74090c9][1] relaxes the RustCrypto release-candidate pins that now have
stable releases. It is not in a published release yet, and the pins it removes conflict
with `russh`, which resolves the same crates via caret requirements. `warpgate.patch`
replays that commit against the published manifest, and additionally adds a `[lints.rust]
warnings = "allow"` so this vendored path dependency's warnings don't surface in Warpgate's
builds.

Beyond 74090c9, `warpgate.patch` also relaxes `rsa =0.10.0-rc.18` to `0.10` and
`pkcs1 =0.8.0-rc.4` to `0.8`, the released versions, which `russh` 0.66.2 and later need
through `ssh-key` 0.7. The released `rsa` returns the primes as `Odd<BoxedUint>`, so
`PrivateKey::generate_rsa` in `src/key/mod.rs` copies them into a `Vec<BoxedUint>` first,
the same line picky 7.0.0-rc.31 has. The manifest also asks `rsa` for `pkcs1v15` beside `std`, as
rc.31 does, so picky no longer builds only when another crate turns that feature on, and
`src/ssh/encode.rs` reads the first prime through `.as_ref()`, as rc.31 does, so the `ssh`
feature builds against the released `rsa`. Those two lines are the only source changes.

`warpgate.patch` has `a/`/`b/` file headers (it covers three files); apply it to the
published crate with `git apply`.

Drop this fork once Warpgate moves to a picky release that contains 74090c9 and asks for
the released `rsa` (7.0.0-rc.31 does).

[1]: https://github.com/Devolutions/picky-rs/commit/74090c9d1ae301c8d46ed04f593acbfb3f5108e8
