# SQL Server cancellation

The collector needs a positive `DONE_ATTN` acknowledgement before it can admit
new work after a cancellation. SQL Server can send this in the message after
the cancelled response. Tiberius 0.13.0 stops at the first message boundary.

`tiberius/` holds the Rust sources, tests, examples, manifests, README and both
licenses from [the published crate](https://crates.io/crates/tiberius/0.13.0).
It differs in one place, how it waits for the acknowledgement:

- It reads on after the first message, as in
  [upstream PR 460 at f177f879](https://github.com/tiberius-rs/tiberius/commit/f177f879dfb83d8a8d8276f02ae61859691b7d11).
  The tests in `token.rs` and `tests/query.rs` come from there.
- It reads whole packets instead of rows. A read that reaches its limit is
  dropped wherever it is, and a packet mostly ends in the middle of a row. From
  there nobody can decode the rest, so the released driver lost an
  acknowledgement that the server had sent. Every message ends with a `DONE`,
  so only the last bytes of a message count. The same bytes in a row are data.

The reader of ordinary responses is unchanged. A missing acknowledgement still
blocks new work. The provider's `read/stopped_tests.rs` holds the tests for
both, because the driver's own tests don't run in this workspace.

Run `python3 -B dev/check-tiberius.py --diff` to audit the patch. Use
`--archive <path-to-tiberius-0.13.0.crate>` with a cached crate for offline
verification. CI compares every file against the original registry checksum
and the three patched file checksums.

When a released driver does both, use that version in the workspace,
remove the patch and exclusion in `Cargo.toml`, regenerate `Cargo.lock` and run
the strict cancellation tests against the owned SQL Server fixture and
`read/stopped_tests.rs`. After both
tests pass, remove this copy, the verification script, the CI comparison and
the vendored-file rule in `.gitattributes`.
