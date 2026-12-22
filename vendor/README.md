# SQL Server cancellation

The collector needs a positive `DONE_ATTN` acknowledgement before it can admit
new work after a cancellation. SQL Server can send this in the message after
the cancelled response. Tiberius 0.13.0 stops at the first message boundary.

`tiberius/` holds the Rust sources, tests, examples, manifests, README and both
licenses from [the published crate](https://crates.io/crates/tiberius/0.13.0).
The only changes come from [upstream PR 460 at f177f879](https://github.com/tiberius-rs/tiberius/commit/f177f879dfb83d8a8d8276f02ae61859691b7d11).
The Attention reader crosses message boundaries while the ordinary response
reader keeps its original behavior. A missing acknowledgement still blocks
new work.

Run `python3 -B dev/check-tiberius.py --diff` to audit the patch. Use
`--archive <path-to-tiberius-0.13.0.crate>` with a cached crate for offline
verification. CI compares every file against the original registry checksum
and the two patched file checksums.

When a released driver includes this fix, use that version in the workspace,
remove the patch and exclusion in `Cargo.toml`, regenerate `Cargo.lock` and run
the strict cancellation tests against the owned SQL Server fixture. After both
tests pass, remove this copy, the verification script, the CI comparison and
the vendored-file rule in `.gitattributes`.
