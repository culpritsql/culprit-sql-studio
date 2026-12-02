# The foundation slice: what it found

The architecture plan builds toward a layered workspace: a portable model at the bottom, one knowledge crate per
database engine above it, and `culprit-core` as the union that lists the engines. Before migrating anything in bulk, a
thin slice of that design was built to answer seven questions. This note records the answers and what they changed.

The short version: the target shape held up, the order of work did not. The slice was scheduled before the model
existed below `culprit-core`, and every part of it ran into that.

## What landed

- Four crates with their dependency rules in `dev/check-boundaries.py`: `culprit-model`, `culprit-protocol`,
  `culprit-check-kit`, and the SQL Server knowledge crate `culprit-mssql` at `crates/engines/mssql/knowledge/`. The
  database drivers were renamed `culprit-<engine>-provider` to free the plain names.
- The error type, the i18n lookup with its catalogs, and the formatter moved into `culprit-model`. `culprit-core`
  re-exports them at their old paths; no caller changed.

## The seven answers

**1. Does the WASM package still build, pass its smoke test and keep its size with the plan model and errors in
`culprit-model`?** Yes for what could move: errors, the lookup and the formatter. The package builds and passes its
checks; its binary grew by 35,442 bytes (0.70%) from code generation across the new crate boundary, with link-time
optimisation already on. The plan model could not move. A plan carries its `Engine`, and plan code asks `engine.spec()`
four kinds of question; a type's own methods live in the crate that defines it, so `Engine` can only move below core
together with what `spec()` returns, which today is one trait of 153 methods whose signatures take the server
description, the dialect and the snapshot. The plan's facts also hold capture provenance. Both have to be separated
first.

**2. Do types generic over an engine export TypeScript that per-engine views can use?** Not in the shape first
designed. A type generic over `E: EngineTypes` with fields of `E::Row` produces no declaration: the generator cannot
express an associated type. What works is a declaration with ordinary type parameters and a Rust alias that projects
the engine's types onto it:

```rust
pub type CapturedRead<E> = CapturedReadFields<<E as EngineTypes>::Row, <E as EngineTypes>::Scope>;
```

Two engines' exports coexist, a hand-written view consumes them without casts, and passing one engine's row to
another engine's view fails to compile. The envelope keeps engines apart; it does not prove that a read holds the rows
of that read.

**3. Can a read's body be written in the knowledge crate against the engine's own session trait?** Yes for the
simplest shape, by a build: SQL Server's suspect pages ran from the knowledge crate on both of its routes, and an
independent review traced eleven cases on each route against the old code and found the behaviour the same. For a
fixed sequence (backup history) and a stateful read with several sources (Agent jobs), partial builds reached passing
tests in the knowledge crate before they were stopped; what resists is not the statements or the decoding but
everything around them that still names core types: identity and scope proofs, row and key validation, coverage and
settlement. That work was parked, not landed (see below).

**4. Does passing the native part beside the snapshot base keep engine types out of the pipeline, refine and the
views?** Not testable yet. The checks crate, where that code lives, sits above core today and below it in the target;
the snapshot base does not exist; the shared jobs view branches through three engine adapters over core types. The
question is asked again once the model holds the base.

**5. Can both stores keep a declared read's rows and rebuild its section with no per-source code?** They already do.
Both stores keep and read back a read's rows through one generic table with a shared payload, and neither has code
for a particular source. The per-source code is elsewhere: validation in core, one publication arm, one named call in
synthesis.

**6. Do the collector, evidence and synthesis work from an erased registry without depending on the union?** Decided,
not built: they may depend on the union. What keeps them generic is a rule that they name no engine, at zero. An
erased codec and a saved read id with a codec version would have bought one stricter dependency arrow at the price of
a new saved format.

**7. How long does a read take to migrate?** One measurement only, and a small one: the shared foundation (session
trait, row types, declaration and runner) took about fifteen minutes of active work, and suspect pages about ten,
each roughly forty-five minutes elapsed including builds and gates. No number exists for the other shapes or for a
whole engine.

## What changed in the design

- **Sections are typed, and the concrete `Section` and `Report` belong to the union.** A section that carries an
  engine's payload names an engine. The model owns the engine-free pieces (the generic section, and shared section
  types generic over their row); the union assembles the concrete ones. Refine and the report views, which sit below
  the union, take the base, the findings and the engine-free pieces.
- **A generic section needs a reason why there is no data**, distinct from a limitation.
- **A read is one bounded acquisition on a qualified session**, which may issue several statements. Two of the four
  reads chosen for the slice are selected captures with no scan route.
- **Services may depend on the union.** The rule that they name no engine replaces the erased registry.
- **Dropped:** a declaration macro and a generated engine-wide row union (plain per-read declarations do the same
  work), and per-source warehouse tables.

## What changed in the order

The split of `culprit-core` comes first: the snapshot base, `Engine` with its portable spec, capture provenance out of
the plan's facts, the plan model, and `culprit-plans` off core. Only then can the WASM package link plans and the model
alone, and only then do engine knowledge crates get reads with meanings. Every stage starts as the slice's parts did:
an analysis of what the move drags along, a ruling, then the move.

## What was built and not landed

Suspect pages in the knowledge crate needed three bridges because the model was not there yet: a feature-gated
dependency from core to the knowledge crate (so the WASM package, which still links core, would not link it), a native
value rebuilt from the saved fact at the union's boundary, and host witnesses passed through opaque types. A bridge
that leans on core's `telemetry` feature is the opposite of where the design is going, so the work is kept on a branch
and returns after the split, without them.

## The WASM package's size

The slice moved code between crates, which does not shrink the package. A measurement taken alongside it shows what
would: the embedded English catalog is 31% of the binary and holds every message of the product, of which the linked
code can reach about one in twelve. Embedding only those takes the binary from 5.1 MB to about 3.7 MB with no change
to what the package exports or says.
