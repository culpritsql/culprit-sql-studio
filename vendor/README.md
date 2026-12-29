# Patched packages

Run `python3 -B dev/check-vendored.py --diff` to audit the patches. Use
`--archives <folder with the .crate files>` with cached packages for offline
verification. CI compares every file against the original registry checksum
and the checksums of the patched files.

## async-trait: compile time

`async-trait/` holds [the published package](https://crates.io/crates/async-trait/0.1.95).
Its macro gives every borrowed argument of an async method a lifetime of its
own and adds `where 'life0: 'async_trait, Self: 'async_trait`. With such a
condition in scope the compiler can't reuse a proof that a future is `Send`, so
it proves the same again for each `impl`
([rust-lang/rust#157595](https://github.com/rust-lang/rust/issues/157595)).
The largest test program took 118 seconds of CPU time to compile with the
published package and 84 with this copy.

The copy gives a borrowed argument the lifetime of the future, which says the
same without a condition. A caller sees no difference, because a longer borrow
fits where a shorter one is expected. All ways to write such a borrow (`&self`,
`&'_ self`, `self: &Self`) are treated alike, so an `impl` may choose another
one than its trait. The same goes for borrows inside a type, as in
`Option<&str>` or `Request<'_>`. Behind `&mut`, in a trait object and in a
function pointer a longer borrow doesn't fit, so there they stay as they are,
and so do lifetimes with a name. An open
[change to the package](https://github.com/dtolnay/async-trait/pull/298)
does the same for methods that borrow nothing but `self`.

Only the packages of this workspace use the copy, through
`[workspace.dependencies]`. Packages of others keep the published one.

After a change, run the package's own tests in a copy outside this workspace
(`cargo test --test test`). When a released version does the same or the
compiler issue is fixed, use the published package, and remove this copy with
its lines in `Cargo.toml` and `dev/check-vendored.py`.

## tiberius: SQL Server cancellation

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

When a released driver does both, use that version in the workspace,
remove the patch and exclusion in `Cargo.toml`, regenerate `Cargo.lock` and run
the strict cancellation tests against the owned SQL Server fixture and
`read/stopped_tests.rs`. After both
tests pass, remove this copy with its lines in `Cargo.toml` and
`dev/check-vendored.py`.
