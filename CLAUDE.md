# Working on Culprit

Read `docs/DESIGN.md` first for UX and behaviour. [Architecture](docs/ARCHITECTURE.md) maps the pipeline from admitted evidence through preparation, operational sections, detection, refinement, ranking and plan annotation, and explains the evidence rules each check follows.

For a provider or evidence change, use [the provider review guide](REVIEW.md) when choosing the owner and again when reviewing the final diff.

## Layout and rules

Use the [architecture guide](docs/ARCHITECTURE.md) for the service boundaries and the
[dependency page](docs/DEPENDENCIES.md) for the package names, engine owners and direct dependencies.
The [new engine checklist](docs/ARCHITECTURE.md#adding-an-engine) covers registration and validation.

### Engines and sources

- Put engine code under `crates/engines/<engine>/`. Use `portable/` for profiles, grammar, products, plan codecs,
  native plan facts and public records. Use `knowledge/` for source declarations, SQL, typed rows, coverage,
  interpretation, checks, sections and wording. Use `provider/` for the driver, sessions, budgets and settlement.
  Use `host/` for the typed driver adapter. Keep all four packages independent of Core, the rosters and other
  engines. Put genuinely shared engine policy in the family crate.
- Preserve source IDs already stored in reports. Give new logical sources lowercase names with hyphens.
  Keep native names such as `system.query_log`. Bind the declared read to the provider. Record a failed or
  incomplete read in coverage and keep unavailable counters as `None`. Use statistics and catalog views. Scope observations to the
  database or declare shared scope. Tag each statement Culprit sends with `/* culprit */`. File-engine sessions
  are read-only and bounded so writers can proceed.
- Keep providers on lower contracts (Model, Protocol, Read and their engine's owner crates). PostgreSQL and
  YugabyteDB supply their planning policies to `culprit-pgwire-host`. Keep wire cancellation and settlement in
  `culprit-pgwire`.
- Implement [`EngineProvider` and `Connect`](crates/culprit-provider-contract/src/lib.rs) in `host/` with the
  engine's own driver and result types. Declare `source_shutdown` explicitly, including for stateless adapters.
  The [Provider Roster adapter](crates/culprit-provider-roster/src/bindings/adapter.rs) projects settled reads into
  Core's types and exposes the [application interfaces](crates/culprit-provider-roster/src/provider.rs).
  Use `ScanSource` for acquisition and settlement, `ProviderReads` for additional observations, `QuerySession`
  for interactive reads and `Provider` for full access. Background work uses the optional `TelemetryProvider`.
  A successful empty lock read requires an observed empty result.
  List background recipes from saved metadata without resolving credentials.
- Register portable owners, Knowledge capabilities and available hosts in `crates/culprit-portable-roster/engines.toml`.
  `dev/engine-roster.py` generates the [engine features](docs/ARCHITECTURE.md#selecting-engines) and Workspace's
  [list of provider declarations](crates/culprit-workspace/src/registry/hosts.rs). Resolve a saved `EngineId`
  through the host's roster and pass the admitted `Engine` or plan scope to generic code. Take plan policy from
  each plan's owner, and counter and catalog policy from the snapshot's owner. Keep saved plan admission,
  collection receipts and per-request language independent of process startup order.
- Native facts in a snapshot must belong to its database engine. Declare the engine on each native
  evidence type. Only independent plan attachments may set their own owner inside a snapshot. Test
  borrowed and saved data with both engines installed, then repeat with the plan owner missing.

### Supported database versions

- Support a release only while its maker still fixes it without a paid extension. On 31 December 2026 the oldest ones
  are SQL Server 2017, PostgreSQL 15, MySQL 8.4 and MariaDB 10.11. Look up the maker's dates before you rely on this
  list, and move it when a release ends.
- Write no code, message, test, fixture or measurement for an older release. Delete what exists only for one.
- Before you delete a version condition, check who else needs it. Azure SQL Database reports major version 12. Amazon
  Aurora MySQL 3 reports MySQL 8.0, and Amazon still maintains it. YugabyteDB reports the PostgreSQL release that it is
  based on, 11 or 15. MariaDB shares some of its reads with MySQL 5.7. A database on a new SQL Server can keep an old
  compatibility level, and a saved plan can come from any release.

### Checks and evidence

- Put shared rules in `culprit-checks` and engine-specific rules with their Knowledge owner. A
  `culprit_check_kit::CheckDecl` names applicability, evidence and output roles and supplies localized
  `CheckText` on demand. Name the check in its owner's `check_list.rs` and register the owner's declaration directly
  with `check!`. Give the name of a shared check a row in Core's `check_table!`; without the row Core doesn't compile.
  List a check that only one engine has in that engine's `own_checks.rs`; a test fails if it's missing. If only some
  engines have the evidence, declare the check `OptIn` and list it in those engines' `analysis_policy.rs`. Identity and
  eligibility must remain stable when the locale changes. Decide typed cases from an admitted `Scan`, set the verdict,
  then word the findings through `Wording`. Give each finding a stable ID, a
  human title, a plain-language summary, a safe fix and a way to verify it. For a report section, declare
  its sources and public fields with the owner, apply the Check Kit declaration on live and retained
  inputs, then render the typed result in each front door.
- Core's native pipeline prepares evidence, composes sections, detects and refines findings, ranks and
  summarizes, then annotates plans. Declare refinement, advisor and dashboard roles as typed facts. Keep
  cross-finding rules in refinement. Synthesis builds portable report parts from authenticated evidence.
- A portable plugin implements `culprit_check_kit::Check` and names its checks in a `check_list!` of its own. Pass
  `culprit_checks::analyze` an admitted scan, its roster and the ordered checks. The first registration of each ID owns
  its slot. A native plugin for
  `Workspace::with_check` implements `culprit_core::Check`. See the [native plugin test](crates/culprit-workspace/tests/check_analysis/plugin.rs).
- Apply the [evidence rules](docs/ARCHITECTURE.md#the-evidence-rules-what-keeps-a-finding-from-being-a-false-flag)
  through Check Kit's `evidence::rate_per_day`, `settings::counter_rate_per_day` and `settings::setting_change`.
  Compare a daily rate only after one hour of data. Say “a day” only with at least 20 hours. Use
  `Workload::over_scans` and `how_often_of` for running totals. Allow a week of counters before asserting
  absence. Prefer an engine verdict to an inference from plan shape. Respect `INDEX_KEEPS_AT_MOST` and
  never drop an existing object in fix SQL.

### Contracts, presentation and services

- Import portable values from `culprit-model`, capture contracts from `culprit-protocol` and engine records from
  their owner. Core assembles the native unions and reports. Derive `ts_rs::TS` for types exposed to the UI
  or CLI. Follow [binding ownership](docs/ARCHITECTURE.md#2-the-snapshot) when changing the published set.
  Run `python3 -B dev/generated_bindings.py --write` and `python3 -B dev/generated_bindings.py --check`.
  Never hand-edit `app/src/gen`.
- `culprit-plans` runs registered owner codecs, portable plan rules, comparison and exports over Model.
  `culprit-wasm` exposes those operations to the typed browser package in `packages/culprit-wasm`. It embeds
  the English browser subset. Build with `python3 dev/build-wasm.py` and run `node dev/smoke-wasm.mjs`.
- Author user-facing messages in the owner's catalog fragment and refresh projections with
  `python3 dev/catalog.py bundle --write`. Use whole sentences and format numbers with `format::`. Keep policy
  in typed facts. Follow [localization](docs/localization.md) and pin a check's English when its wording moves.
  The UI renders database-sourced text as text only. Never use `dangerouslySetInnerHTML`.
- Keep Core out of the production dependencies of Collector, Collector Host, Evidence, Checks, Synthesis and
  Warehouse. They receive owner capabilities from the host. Use portable fixtures in lower and Knowledge
  crates. Put tests that require the native union in Workspace. Install store and recovery readers at
  composition and enable the adapters' `write` features in the writer. See the [service graph and its gate](docs/ARCHITECTURE.md#native-service-graph).
- Workspace composes native providers, authentication adapters and secret stores. Authentication providers in
  `crates/authentication/` receive explicit secret-store and command-runner interfaces. `culprit-process` owns
  child process execution. Database providers, stores and recovery adapters receive resolved credentials or
  credential interfaces. Keep source, recovery, warehouse and staging credentials in independent named
  profiles. Never serialize, log or include secrets in errors.

## Validation: choose the scope before compiling

These rules apply to every coding agent. `AGENTS.md` links to this file; keep one set of instructions.

1. **Choose checks from the diff.** Before a build, identify the changed areas and the behavior to verify. Documentation, agent instructions and comments need no Rust or UI build. A backend change does not require a desktop bundle, and a website change does not require Cargo.
2. **Iterate narrowly.** Make a coherent edit, then run the affected test module or crate. A filtered test run must execute the intended tests; zero matching tests is not validation. Use `cargo check` only when compilation feedback before linking is useful, not as a mandatory step before tests. Do not run check → build → test → Clippy after every edit.
3. **Finish once.** Review the final diff and fix concrete findings before the final gates below; run cheap applicable checks first. Include consumers when a shared type, parser, evidence rule or public API changes. Record commands, scope, exit status and test counts. A passing command remains valid until relevant inputs change; prose-only edits do not invalidate binary tests. Re-run affected checks after a fix, not every previously passing gate. Never repeat a full suite merely for reassurance.
4. **Generate before checking consumers.** When findings, plans or derived views change, run `python3 dev/refresh-demo.py` once after the Rust edits settle, review the output, then run the final backend and UI checks. That script builds its own CLI and regenerates reports and sidecars; do not prebuild them separately. Review golden diffs before accepting intended wording changes. Do not refresh fixtures for unrelated edits or accept changed output just to turn a test green.
5. **Separate validation from delivery.** On a pull request, CI runs the tests on Linux, and on Windows and macOS the tests of the code that differs there. `guards.yml` compiles alone each package that the change can have broken that way, as far as 9 minutes allow. `.github/workflows/full-suite.yml` runs the rest for each release tag: all tests and Clippy on Windows and macOS, the longest simulation and every package on its own. `release.yml` drafts a release only if it is green. Local release builds, bundles, signing, installed-app updates, smoke runs and releases are separate work, performed only when requested or needed for the specific behavior being changed. Report any required check that could not run; do not silently omit coverage to save time.

### Checks by change

Run commands from the repository root unless a working directory is shown. Use the existing lockfile; when changing dependencies, update it deliberately, then validate with `--locked`. A new crate must pass `deny.toml` (permissive licenses, no open advisories, crates.io only), which CI's "Dependencies and features" job checks with `cargo deny check` alongside `bun audit`; an accepted advisory is an entry there with its reason. The same job runs `python3 dev/licenses.py` (needs `cargo install cargo-about --locked --features cli`), which writes the third-party notices every release ships under `deny.toml`'s licenses; a dependency whose license it can't read fails there.

| Change | During implementation | Final validation |
|---|---|---|
| Docs, instructions, comments only | Read the diff; verify paths and commands | `git diff --check`; no compilation |
| Cargo manifests or engine roster | For roster changes run `python3 -B dev/engine-roster.py --write` first. Run `python3 -B dev/dependency_page.py --write` and review [the dependency page](docs/DEPENDENCIES.md) | `python3 -B dev/dependency_page.py --check` and `python3 -B dev/check-boundaries.py` plus the affected gates below |
| Rust backend (`crates/`) | The affected crate/module: prefer `--lib` unit tests during rapid iteration (e.g. `cargo test --locked -p culprit-checks --lib` or `cargo test --locked -p culprit-postgres-provider --lib`), then run the affected integration module (`cargo test --locked -p culprit-workspace --test all check_analysis::brief::`) once edits settle | `cargo fmt --all --check`; `cargo test --locked --workspace --exclude culprit-app`; `cargo clippy --locked --workspace --exclude culprit-app --all-targets -- -D warnings` |
| Rust model or generated UI contracts | Run the binding writer and drift check above, then affected behavioral tests | Backend gates and, after generation, `cd app && bun run check` |
| Provider registration, feature gates or embedding API | Affected workspace/plugin tests | Backend gates plus `cargo test --locked -p culprit-workspace --no-default-features --test all plugin::` and `cargo clippy --locked -p culprit-workspace --no-default-features -- -D warnings` |
| React, TypeScript or app styles | `cd app && bun run check` (typecheck, `bun test` and Biome lint; `bun test src/lib/<name>.test.ts` for one module); `cd app && bun run e2e` when interactions change (Playwright against the demo; `bunx playwright install --only-shell chromium` once); inspect changed layout in the browser when applicable | The same checks on the final UI; `cd app && bun run build` when bundling, imports, assets or dependencies are affected. No Cargo for UI-only changes |
| Desktop Rust (`app/src-tauri`) | `cargo test --locked -p culprit-app --lib`, with a test filter when useful | `cargo fmt --all --check`; unfiltered desktop library tests; `cargo clippy --locked -p culprit-app --all-targets -- -D warnings`; UI/backend gates only if those areas also changed |
| Marketing website (`site/`, `dev/site*`) | `bash dev/site.sh`; inspect the generated site when its behavior/layout changes | Site checks only; no desktop or backend build |

Coverage is measured, not gated: `python3 dev/coverage.py` (needs `rustup component add llvm-tools`; builds in `target/coverage`, leaving `target/debug` alone) prints line and function coverage per crate and UI area, counting UI files no test loads as uncovered. Run it when the question is what the tests reach, not as a gate.

A crate's `tests/*.rs` files are modules of one binary: list a new file in `tests/all.rs`, and use `--test all module::` to select one module. Do not turn each file into a separately linked test binary. Library doc tests are disabled because there are no Rust documentation examples; do not force `cargo test --doc`. If executable Rust examples are added to documentation, enable and run doc tests for that crate.

For an intentional change to what users read, accept the reviewed golden diff with `CULPRIT_UPDATE_GOLDEN=1 cargo test --locked -p culprit-workspace --test all golden::`. The final backend suite includes the golden checks, so a separate unchanged golden run is unnecessary.

### Preserve the cache and diagnose idle work

- Keep the existing repository `target/`, toolchain, profile (`split-debuginfo = "off"` in `[profile.dev]` of `.cargo/config.toml` so macOS never accumulates unpacked `.rcgu.o` object files in `target/debug/deps/`) and feature set during iteration. Do not switch to release builds, relocate `CARGO_TARGET_DIR`, change `RUSTFLAGS`, or run `cargo clean` as a speed fix. These invalidate cached work. When an artifact is proven stale, clean only the affected package. Avoid dependency installs when the installed dependencies already match the lockfile.
- Run one Cargo command at a time per checkout. A second command waiting on Cargo's build lock provides no extra coverage. Inspect the owner before launching another command; never kill another session's work. Binding generation and fixture writes must finish before validating their consumers. Independent read-only checks may run alongside Cargo.
- Quiet output alone is normal. If output is quiet **and** the compiler/test process uses little CPU for 30–60 seconds, inspect the process and its children before waiting longer. Distinguish a Cargo lock, active compilation/linking, a running test and an OS loader/security wait. On macOS, sample a stalled process and correlate system-policy logs; a process waiting before `main` is not a slow Rust test. Capture evidence privately, explain the cause, and resume the existing run where possible. Do not restart builds blindly or disable security controls.
- Report progress at least once a minute during long validation: what is running, whether it is working or blocked, and the next step. At handoff, retain completed commands/results and active process/log locations so the next agent does not rebuild just because the session changed.

For the fixture UI, `cd app && bun run dev` starts the browser demo. Before using its editor or running `bun run e2e`, follow the [browser package build instructions](packages/culprit-wasm/README.md) once and again after portable editor changes. `bun run check` and the desktop adapter work without this package. `cd app && bunx tauri dev` launches the desktop app when the task needs it. Demo databases with planted problems: `dev/postgres` (Docker, port 55432) and `dev/mssql` (Docker, port 14333). Tests use saved snapshots unless live collection itself needs validation.
