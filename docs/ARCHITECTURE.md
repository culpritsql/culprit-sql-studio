# How Culprit is built

[Product design](DESIGN.md) describes what Culprit shows. This guide follows the code from a
database read or a plan file to the report someone sees. The [dependency page](DEPENDENCIES.md)
links every Rust package to its manifest and shows which packages reach the browser.

```text
Database → provider sessions → settled evidence → admitted scan
         → prepare → operational sections → detect → refine → rank and summarize
         → annotate plans → report → desktop, CLI, MCP or archive viewer

Plan file → format reader → portable tree and tagged native facts
          → insights, comparison and export → native tools or browser
```

Every operation receives its roster from its host. The roster resolves a saved `EngineId` to an
immutable `Engine` handle with a `Profile`. Two operations in the same process can use disjoint
rosters. A provider settles native work before releasing evidence. Checks and views can then run
without the database.

| If you are changing… | Start here |
|---|---|
| A database read | [Source contracts](#1-sources-what-a-provider-reads), [provider sessions](#provider-collection-boundaries) and [the review guide](../REVIEW.md) |
| A check, severity or suggested action | [Pipeline](#3-the-pipeline-from-a-snapshot-to-a-report), [refinement](#refinement-decisions) and [evidence rules](#the-evidence-rules-what-keeps-a-finding-from-being-a-false-flag) |
| A saved scan, binding or export | [Snapshot and TypeScript contracts](#2-the-snapshot), [provenance](#retained-evidence-and-provenance) and [views](#views-built-on-a-report) |
| A command, agent tool or desktop request | [Workspace services](#workspace-services), [agent contract](agents.md) and [desktop lifecycles](#desktop-request-lifecycles) |
| A collector recipe or archive reader | [Service graph](#native-service-graph), [telemetry registration](#extending-native-telemetry) and [collector guide](collector.md) |
| An engine or plugin | [Extension points](#extending-culprit), [engine checklist](#adding-an-engine) and [tests](#testing) |

## Ownership and dependency direction

| Boundary | Ownership |
|---|---|
| Model | Portable values, ownership traversal, SQL grammar mechanics, plan trees and tagged wire admission. |
| Engine directory | `portable/` owns its profile, grammar, products, plan codecs, format-native facts and public records. `knowledge/` owns declared reads, meanings, checks, sections and wording. `provider/` owns the driver, acquisition and settlement. `host/` exposes the driver through a typed contract. |
| Rosters | [`engines.toml`](../crates/culprit-portable-roster/engines.toml) declares portable owners, Knowledge capabilities and available hosts. The generator produces Rust registrations and Cargo feature wiring. The binding writer publishes the browser contracts. |
| Analysis | Protocol frames typed captures. Check Kit supplies evidence rules and typed decisions, verdicts and wording. Checks and synthesis consume scoped scans and owner contributions. |
| Storage and front doors | Evidence defines durable shapes and read contracts. Collector writes and publishes. Warehouse reads and verifies the originals selected for replay. Hosts select adapters and language and present the resulting reports. |
| Browser | WASM links generic Plans, Model and the portable roster with codecs. It parses and analyses locally with no database driver, native capture or Core dependency. |

Generic code takes a fact from an admitted profile or an owner contribution. Portable plan rules never
interpret captured evidence. A native plan companion stays attached to its own owner and is admitted
with the plan. A section or wording recipe carries the evidence or arguments needed for presentation.

Import a record from the crate that declares it. Core binds concrete native unions and reports,
including the receipt and context types supplied by Protocol. Portable records that carry such
values take them as type parameters so the lower layer can depend on Model alone. The engine's
Knowledge modules validate and interpret the bound values. The SQL Server UI derives its
[report types](../app/src/views/mssql/reports.ts) from generated sections and observations.
This keeps each presentation tied to its admitted evidence without duplicating generic arguments.

### Native service graph

These services have no production path to Core in any feature or target selection. Native hosts
supply owner registrations, credentials and adapters at composition.

| Service | Boundary |
|---|---|
| Collector | Settles admitted captures, writes private artifacts and publishes through injected writer interfaces. |
| Collector Host | Owns the local outbox and fleet journals, the schedule they save, recovery storage and the transactions that keep their records consistent. |
| Evidence | Owns durable capture shapes, receipts, read registrations and exact-original verification. |
| Checks | Opens an admitted Check Kit scan and runs and ranks the supplied diagnoses. |
| Synthesis | Interprets authenticated retained inputs and returns checked report parts through the same analysis contracts as live scans. |
| Warehouse | Configures registered read adapters and supplies bounded, authenticated readback to a host-provided projection. |

Core's [policy registry](../crates/culprit-core/src/engines/own_policies.rs) takes each engine's analysis policy and
its answers from the list that `dev/engine-roster.py` generates. The policy supplies the engine ID. Duplicate IDs fail
registration and conflicting ownership claims fail admission. Callers use the roster installed for their request.

Engine-specific answers live in [`OwnPolicies`](../crates/culprit-check-kit/src/own_policies.rs) and the answer groups
that `dev/engine-roster.py` generates in [`culprit-knowledge-roster`](../crates/culprit-knowledge-roster/src/lib.rs).
Each selected group requires answers to all its questions. `query_histories` enables saved query history
independently of `remote_reads`, which describes page reads from remote storage.

An engine that saves its settings names the type of their formats with `settings` in `engines.toml`. That type answers
[OwnSettings](../crates/culprit-check-kit/src/own_settings.rs): how a saved row is read, which product and
version the server is, and whose settings they are. What only one engine records about a session is a type
of its Knowledge, which `session` in `engines.toml` names. That type answers [OwnSession](../crates/culprit-check-kit/src/own_session.rs) for
the census: the databases, the fields of its own and the client that a session belongs to. PostgreSQL and
YugabyteDB share one family implementation. The `session_of` and `kept_of` entries preserve a shared
wire tag even when only one family member is compiled. The census still counts sessions without
engine-specific details.

What an engine compares of two scans is in its [OwnHistory](../crates/culprit-check-kit/src/own_history.rs). Each group of
its counters says how far an earlier scan goes for it, and the
[window](../crates/culprit-checks/src/history/baselines.rs) that all engines share chooses the scan at which the
group starts. Core [finds the scans](../crates/culprit-core/src/analysis/history/baselines.rs) and lends them to the
engine. A digest asks the same place how many events came since its previous report. An unsupported counter stays
unknown, including when a previous scan recorded a total.

A [replication read](../crates/culprit-core/src/engines/replication.rs) uses its target owner, or a single owner
that claims every source. Without a common owner, the view resolves each admitted row independently.
An unrecognized row cannot supply native session details or conditions.

[Diagnostic input qualification](../crates/culprit-core/src/engines/diagnostic_inputs.rs) asks
[`OwnDiagnosticInputs`](../crates/culprit-protocol/src/diagnostic_inputs.rs) and returns the
diagnostic source kind and measurement scope together. Both admission and replay reject an original
source name reserved by another engine. ClickHouse requires the node that served a database read or
an exact shared node and process epoch. SQL Server worker queues keep their server scope even when
the connection targets one database.

Core assembles concrete reports and native presentation. Each provider uses its own knowledge.
Workspace and the front doors compose
the services with the installed providers, readers and writers. Read-only adapters expose typed
options and factories through Evidence's
[`ReadRegistration`](../crates/culprit-evidence/src/adapter_registration.rs). The write composition
selects writers through the adapters' `write` features. Archive Web consumes the read composition.

Each database provider depends on its own engine contracts. The
[boundary check](../dev/check-boundaries.py) verifies the resolved graphs across features and
targets, including which test dependencies are allowed. All four engine packages are independent
of Core, the rosters and other engines. The Provider Roster binds settled acquisitions to Core's
`SnapshotAcquisition`.

PostgreSQL and YugabyteDB share [Pgwire](../crates/culprit-pgwire) for transport and
[Pgwire Host](../crates/culprit-pgwire-host) for the read session. Each engine supplies its own
plan decoder and planning policy. Shared grammar or transport carries no assumptions about
catalogs, workload counters or storage.

Model, Protocol, Read, Admission, Auth and Check Kit define the lower contracts. Keep test fixtures
at the same layer. Put tests that need Core's native union in Workspace's integration suite. The
browser links Model, Plans and the portable roster with codecs. It embeds the English messages
that its functions ask for, and parses and analyzes plans on the client.

CLI and MCP tests replay [recorded capture inputs](../crates/culprit-core/src/telemetry/identity/fixture/recorded.rs).
The [Workspace capture test](../crates/culprit-workspace/tests/recorded_captures.rs) constructs
the native originals and compares every named case with the recorded JSON. When an intentional
change affects those inputs, review the changed cases and regenerate the corpus with the same test.

```sh
CULPRIT_UPDATE_FRONT_DOOR_CAPTURES=1 cargo test --locked -p culprit-workspace --test all recorded_captures::front_door_inputs_match_native_builders
```

Run `python3 -B dev/check-boundaries.py` to check the resolved production graph
with default, featureless, all-feature and all-target selections. The
[warehouse read check](../dev/warehouse-read-boundary.py) verifies the reader and writer selections
from their manifests. An all-target dependency check uses the edge kinds specified by its caller.

### Selecting native policies

The request roster admits an engine. The engine supplies the decisions. Core owns the order of
operations, the lifetime of each projection and the handling of missing evidence.

| Consumer | Where the engine answers | Responsibility |
|---|---|---|
| [Snapshot sharing](../crates/culprit-core/src/redact/snapshot.rs) | [`ShareOwn`](../crates/culprit-model/src/own_facts.rs), [`CounterSharing`](../crates/culprit-check-kit/src/own_policies.rs) and [`OwnRemoteReads`](../crates/culprit-protocol/src/own_remote_reads.rs) | Say what a shared copy shows of its own facts, of its counters and of what a plan read from other machines. |
| [Source labels](../crates/culprit-core/src/redact/sources.rs) | [`OwnPolicies`](../crates/culprit-check-kit/src/own_policies.rs) | Recognize the sources, replication views, properties and error codes that may remain public. |
| [Scan coverage](../crates/culprit-workspace/src/scan.rs) | [`ScanSources`](../crates/culprit-protocol/src/scan_sources.rs) | Declare the reads of a scan and account for optional evidence. |
| Catalog and drift | [`OwnCatalog`](../crates/culprit-check-kit/src/own_catalog.rs) | Interpret definitions, key columns and index eligibility. The destination owns drift SQL. |
| Snapshot comparisons | [`OwnHistory`](../crates/culprit-check-kit/src/own_history.rs) | Say since when its counters count and whether a plan comparison proves recovery. |
| Retained query history | [`OwnRemoteReads`](../crates/culprit-protocol/src/own_remote_reads.rs) | Sum up what a plan read from other machines. Evidence chooses the summary once for every population of an admitted capture. |
| [Rows of a follow-up read](../crates/culprit-core/src/telemetry/collection_references.rs) | [`OwnPromises`](../crates/culprit-protocol/src/own_promised_rows.rs) | Say which rows the read promised, and count them page after page. A capture without one of them isn't complete. |
| [Rows about replicas](../crates/culprit-core/src/engines/replication.rs) | [`OwnReplication`](../crates/culprit-check-kit/src/own_replication.rs) | Say what a row in a form of its own means, and which member of the server had to answer for it. The shared form needs only the `ReplicationPolicy`. |
| [Reads of cached statements](../crates/culprit-core/src/telemetry/own_rows.rs) | [`OwnCachedStatements`](../crates/culprit-protocol/src/own_cached_statements.rs) | Say which rows a read of its statement cache may hold, and which text and plan a row proves. Core only says what a read recorded about itself: its dataset, its two times and its header. |
| [The cost of a session's reads](../crates/culprit-core/src/telemetry/read_metrics/session_work.rs) | [`OwnSessionWork`](../crates/culprit-protocol/src/read_metrics/session_work.rs) | Say which record its own count of a session's work is, which read that record belongs to, and what it adds up to. Core keeps the record beside the read and charges it once. |
| [Settings from a source of their own](../crates/culprit-core/src/engines/settings.rs) | [`OwnSettingsSources`](../crates/culprit-protocol/src/own_settings_sources.rs) | Say which settings it reads beside those of a server, whom a request may ask about, and which rows such a read may hold. |
| [The growth of the log around a wait](../crates/culprit-core/src/analysis/views/commit_pipeline/growth.rs) | [`OwnLogGrowth`](../crates/culprit-check-kit/src/own_commits.rs) | Say which captures show how big its log was, how much it grew from one to the next, and which transaction wrote it. Core compares place and time of each capture with the request first. |
| Local reports | [`OwnReports`](../crates/culprit-check-kit/src/own_reports.rs) | Interpret the captured dataset under the admitted owner, including a read with zero rows. |

During export, `SnapshotShare` gets its rules and its vocabulary from the same `OwnPolicies`.
Core walks the plans once, drops rejected page summaries
and records one gap while continuing with later plans. An independent plan attachment still needs
its own engine from the request roster.

For example, a SQL Server sharing change belongs in its
[Knowledge](../crates/engines/mssql/knowledge/src/redact.rs). Test the same measurement
with a second owner to confirm that its shape alone cannot select SQL Server policy. A test of
the traversal can supply `OwnPolicies` of its own.

For operational reports, the outbox and the archive reader return a
[`VerifiedSnapshotRead`](../crates/culprit-protocol/src/captured_snapshot/read.rs). It owns the
rows and their checked positions together. Each request still admits the owner against its own
roster. SQL Server borrows the `VerifiedPopulation` from this read to interpret instance resources
and check pool membership. A population carries the source, rows and completeness claim.
Only the original read carries the receipt. Editing the raw capture requires fresh verification
before reporting.

Check Kit's `assess_with` receives the check's additional observation separately from
the engine's evidence rules. Pass `None` for unknown, `Some(false)` for a known absence and
`Some(true)` for a confirmed observation.

For retained query history, implement `HistoryDomain::page_summarizer(owner)` and call
`history.prepare(owner, parse)?` to validate the owner before iterating the populations.

## Extending native telemetry

A provider registers each collectable dataset or focused read in its recipe catalog. `culprit collect collections <connection>` reads the selected registration from saved metadata. `culprit collect once` resolves named snapshots from those same recipes. Focused requests require their original receipt and execution scope.

The owner's declarations define which original populations each analysis accepts. Core registers
their native projections for archive replay and MCP enumeration. Scan attachment has a separate
eligibility check because a replayable report may accept several datasets while only one supplies
the evidence required for an attachment.

## The crates

This table groups packages by responsibility. The generated [package list](DEPENDENCIES.md#direct-dependencies)
shows every required and optional workspace dependency. Refresh it with
`python3 -B dev/dependency_page.py --write` after a manifest edit.

| Crates | What they own |
|---|---|
| [`culprit-model`](../crates/culprit-model), [`culprit-engine-owners-derive`](../crates/culprit-model/engine-owners-derive) | Portable values and a typed ownership traversal. The derive runs on the build host. |
| [`culprit-typescript`](../crates/culprit-typescript), [`culprit-typescript-macros`](../crates/culprit-typescript/macros), [`culprit-workspace-contracts`](../crates/culprit-workspace/contracts) | The stand-in for `ts-rs`, and the program that writes Workspace's types for the UI. |
| [`culprit-portable-roster`](../crates/culprit-portable-roster), [`crates/engines`](../crates/engines) | Shipped portable registrations and owner crates. PostgreSQL and YugabyteDB share a family crate for shared portable policy. |
| [`culprit-plans`](../crates/culprit-plans), [`culprit-wasm`](../crates/culprit-wasm) | Registered plan, deadlock and event readers, generic plan analysis and explicit-clock exports. WASM exposes the plan operations to the browser. |
| [`culprit-protocol`](../crates/culprit-protocol), [`culprit-read`](../crates/culprit-read) | Typed capture contracts, admission, page lifecycle and settlement. |
| [`culprit-provider-contract`](../crates/culprit-provider-contract) | The typed driver interface an engine host implements over Model, Protocol and Read. |
| [`culprit-provider-roster`](../crates/culprit-provider-roster) | Adapts the selected drivers to the application's native unions and dynamic provider interfaces. |
| [`culprit-driver-stream`](../crates/culprit-driver-stream) | Bounded row delivery, backpressure and cursor cleanup for the SQL Server and MySQL drivers and the PostgreSQL wire host. |
| [`culprit-pgwire`](../crates/culprit-pgwire) | Shared wire transport for PostgreSQL and YugabyteDB. It owns the connection driver, route lease, notice count and read cancellation. Its workspace dependencies are Model, Protocol and Read. |
| [`culprit-pgwire-host`](../crates/culprit-pgwire-host) | Adapts the admitted provider session to the transport. The selected provider supplies the statement suffix, what goes in front of a read, planning policy and decoder. The host checks ownership before it sends planner work. |
| [`culprit-admission`](../crates/culprit-admission), [`culprit-auth`](../crates/authentication/culprit-auth) | Typed admission at saved and live boundaries, and authentication services provided by a host. |
| [`culprit-core`](../crates/culprit-core) | Native union, owner registry, native scan and replay composition, and concrete report assembly. |
| [Database providers](../crates/engines), [`culprit-querylog`](../crates/culprit-querylog) | Source sessions and read-only acquisition. Query Log reads existing application logs and groups statements over the logs' own period. |
| [`culprit-check-kit`](../crates/culprit-check-kit), [`culprit-checks`](../crates/culprit-checks), [`culprit-synthesis`](../crates/culprit-synthesis) | Check and section contracts, portable scan analysis, and reconstruction of checked report parts from retained evidence. |
| [`culprit-evidence`](../crates/culprit-evidence), [`culprit-warehouse`](../crates/culprit-warehouse) | Durable schemas, verification and read-side replay. |
| [`culprit-collector`](../crates/culprit-collector), [`culprit-collector-host`](../crates/culprit-workspace/collector-host) | Source-independent capture and publication, plus the engine-independent journals and recovery store. See [Collector](collector.md). |
| [Telemetry stores](../crates/telemetry), [recovery backends](../crates/recovery), [notification adapters](../crates/notify) | Analytical delivery and access, original-evidence storage, and notification delivery. |
| [`culprit-store-registry`](../crates/culprit-workspace/store-registry), [`culprit-native-collector`](../crates/culprit-native-collector) | Feature-gated read and write store registration, and the background service that collects, recovers, delivers and analyzes native captures for a host. |
| [`culprit-workspace`](../crates/culprit-workspace), [`culprit-cloud`](../crates/culprit-cloud), [authentication](../crates/authentication) | Native composition, workspace state and secret references, cloud discovery and metrics, and injected credential providers. |
| [HTTP](../crates/culprit-http), [Process](../crates/culprit-process) | Shared HTTP clients and bounded child processes. |
| [CLI](../crates/culprit-cli), [MCP](../crates/culprit-mcp), [archive web](../crates/culprit-archive-web), [desktop](../app) | Terminal, tool server, read-only archive viewer and desktop presentation. |

### Selecting engines

The [roster generator](../dev/engine-roster.py) forwards each engine feature from Workspace to the
Provider Roster, then to Core and its Knowledge and Portable rosters. Core and Workspace default to
`all-engines`. For a SQLite-only build, select one package and disable its defaults.

```sh
cargo check --locked -p culprit-workspace --no-default-features --features sqlite
cargo build --locked -p culprit-cli --no-default-features --features engine-sqlite
```

Core and Workspace use the engine tag. CLI and MCP prefix it with `engine-`. With no engine selected,
Workspace installs no built-in driver. Cargo combines features requested by packages built together,
so a workspace-wide build can select more engines than a single product. The request roster still
controls which compiled owners can handle a particular input.

Portable's `native-profile` and `plan-codecs` extend only the selected owners. WASM explicitly selects
`all-engines` and `plan-codecs`. Core's generated [build script](../crates/culprit-core/build.rs)
reads only Cargo features. It enables a capability when a selected owner supplies it. Generated unions
contain only the selected variants and can be empty. Building from these files requires no Python.

Built-in database providers and built-in authentication adapters have independent Cargo features. Workspace's
shipped defaults include `auth-aws` and `auth-azure`; a build without them keeps the authentication and cloud
injection contracts and registers no corresponding built-in adapter. Disabled native profile kinds are refused
when configuration is decoded. An unresolved bundled RDS certificate marker also refuses before credential or
native acquisition; an explicit certificate file remains its own input.

The [provider collection section](#provider-collection-boundaries) describes the scan concurrency
and deadline used by each reader.

### Workspace services

A `Workspace` owns its configured stores, engine roster, checks, authentication and provider factories.
Each handle borrows those dependencies. A new handle sees the current configuration without copying it.

- `workspace.connections()` returns `Connections`. It manages saved identities, imports, discovery, credentials,
  certificates, telemetry recipes and provider creation. `ProbeRequest` selects a saved connection, a draft,
  candidate settings or an SSH change.
- `workspace.reports()` returns `Reports`. `ReportTarget::Latest` selects by `ReportOptions`, including the requested
  window and workload population. `ReportTarget::Exact` pins a report ID. Offline replay, history, digest and
  advisor reads use the admitted saved files and checks. Reports has no provider factory, and a redacted export
  needs no key.
- `workspace.execution()` returns `Execution` for read-only queries, plans, live reads, dashboards and session
  actions. It checks the saved route, read-only status, server parser, production policy and required approval.
  `PreparedPlan` keeps a plan with its presentation policy. `PreparedLive` retains the engine that supplied the
  session data, so a later alias change cannot select a different session classifier or disclosure policy.
- `workspace.queries()` exposes the saved query store. Running a saved query goes through `Execution`.
- `workspace.timeline()` returns `Timeline` for period comparisons, marks, historical events and cloud context.
  Each operation uses that workspace's report directory and the requested period.

The caller passes an operation observation to `Workspace::scan` alongside a reference to `SnapshotOptions` or
a `ScanRequest` with an application query log.
`WindowMinutes` checks the one-minute to 90-day range at construction and during decoding. The scan clock starts
before provider authentication. `Workspace::observed_probe` and `Workspace::scan_attempt` settle the underlying
operation before projecting its acquisition evidence. The front door schedules work and decides when to publish.
A publication refusal withholds the receipt as well as the result.

The scan and replay paths both call `culprit_core::analysis::history::Preparation::apply`. Core admits the native
snapshot facts and adapts them for `culprit_checks::history::trends::WorkloadPreparation`. Checks owns counter
comparability, history windows, trends, baseline selection and period comparison. Workspace's `SavedHistory` in
`reports/history.rs` inventories the files once per operation, reads the requested records and checks their owners.
It supplies the `HistoryReader` and `ScanHistory` interfaces without putting disk access in analysis.

`files.rs` owns the desktop export writer shared by query results, plans and reports: document extensions only,
a plain filename, a size limit (`MAX_EXPORT_BYTES`) and exclusive creation in Downloads. Files inherit the folder's Windows access rules;
macOS/Linux files use owner-only read/write permissions. Result serialization
lives beside the grid in `app/src/lib/result-export.ts`; it exports the loaded result and yields between row batches.

Interactive database work uses the shared policy in `culprit-model/src/limits.rs`: a deadline for queries and measured
plans (`QUERY_TIMEOUT`), a shorter one for observations (`OBSERVE_TIMEOUT`), and a cap on retained result rows and cell
data (`MAX_RESULT_ROWS`, `MAX_RESULT_BYTES`). The numbers live on those constants, with what they bound; this page names
them so it stays true when one is tuned. The same goes for the discovery, subprocess and SSH limits below. `execution.rs` bounds
the provider future, including database connection setup and server validation, with one deadline per operation;
human credential sign-in happens before that deadline. Wait samples have their requested duration plus bounded
overhead. Dropping a caller signals cancellation; owned native workers retain their sessions until protocol completion
or file close is established. Unconfirmed shutdown closes further admission for that owner. Native workers keep an `OperationGuard` in the async
caller and observe its handle before starting work and in SQLite's VM progress handler, including time spent queued.
Providers use `ResultBudget` before allocating display values and drain network results through completion even after
retention stops, so a late failure cannot become a successful write. Runtime providers follow the same cancellation
and retention contract; the workspace also clamps the row request before handing it to them.
Desktop discovery and table previews share ordered request ownership per window. Leaving a Data tab, replacing a
preview, reloading or closing its window drops its backend future. A preview replacement waits for the retired
future to release its workspace permit before starting.
Table previews use [`table_preview_sql_for_grammar`](../crates/culprit-model/src/sql/preview.rs) to keep a filter inside its WHERE expression under every supported
quoting mode, quote identifiers and bound server rows. `Execution::preview_table` holds a workspace-wide permit,
uses the same read-only checks as the editor, and dispatches `Provider::preview` with its own budget (`PREVIEW_TIMEOUT`).

Every engine stops a person's statement when its caller leaves or its limit passes, and waits up to
`STOP_CONFIRMATION_TIMEOUT` for the server's confirmation. PostgreSQL and YugabyteDB send a cancel request, one at a
time, until the reply or the original session has ended. SQL Server sends Attention. MySQL/MariaDB send KILL QUERY on a
control session; a unique leading comment guards against server-local IDs behind proxies. SQLite interrupts its
connection. ClickHouse gets KILL QUERY for the random ID of that one request, again each second until the request
answers, and stops it by itself at the time limit sent with it. The
[interruption suite](../tests/support/interruptions.rs) holds each provider to these promises with a scripted server,
and the roster's tests fail for an engine that doesn't run it.

The collector's reads wait as long. A capture gives its source `SOURCE_SETTLEMENT_TIMEOUT` to close, which holds that
wait, and only `SOURCE_SHUTDOWN_TIMEOUT` once the collector shuts down. The scheduler plans each read with the shorter
time, so a server that is slow to confirm a stop delays the next read instead of making every plan longer.

Background reads require the native timeout policy; explicitly requested previews also have client cancellation
when the server cannot apply an optional timeout. Worker slots include cancellation and bounded disconnects. The client query clock starts after setup. Cancellation requires the original statement's
protocol completion and settlement of every dispatched control command. KILL acceptance only proves that the
control command completed; it does not prove the target stopped. A broken socket leaves shutdown unconfirmed and
fences further provider reads. Shared `culprit_read::ReadWork` guards preserve that fence if a native worker panics
or is abandoned. See [MySQL KILL](https://dev.mysql.com/doc/refman/8.4/en/kill.html).
Limits protect
returned data and query lifetime; a server-side sort or selective-looking predicate can still need a scan.

The editor keeps scratch SQL in device storage, scoped by the saved alias and logical database endpoint.
A bounded metadata index records tabs and selection; each tab has its own SQL body so a keystroke does not
serialize other queries. Renaming moves only the index; removing the connection deletes the index and its bodies. Results and execution confirmations are never restored,
and failed writes keep the prior index and surface an error in the editor.

Cloud discovery uses `culprit-cloud/src/discovery/paging.rs` and returns `DiscoveryResult` to the CLI and desktop: up to
`DISCOVERY_LIMIT` matches, a `has_more` indicator and bounded warnings. It retains one source page plus matching rows,
stopping at the first match past the limit, which establishes that more exist. AWS CLI calls ask for `PAGE_SIZE` rows
(`--page-size` and `--max-items` alike) and resume through the CLI's opaque `NextToken`; they never aggregate the whole
RDS inventory. Azure Resource Graph uses the same `$top`, stable ordering and `$skipToken`. Flexible-server collections follow `nextLink` only within the original
HTTPS host and collection. Unpaged ARM responses are still bounded by size.

Searches share a gate (`SEARCHES`), a deadline (`SEARCH_TIMEOUT`) and a request budget (`MAX_REQUESTS`).
[Process](../crates/culprit-process/src/lib.rs) gives CLI subprocesses a deadline and stdout/stderr limits, and uses process groups / Windows Job
Objects to kill the owned process tree when canceled. ARM inventory bodies share the stdout limit (`MAX_OUTPUT`); native
HTTP readers are gated (`http.rs::INVENTORY_HTTP`) and retain their permits until they finish, including after an async
caller retires. Queued
native reads check their caller's operation guard before starting. Exhausted budgets, malformed/repeated cursors and
partial source failures cannot produce a complete empty result. Exact remaining counts are intentionally absent.
CLI bulk saving refuses incomplete results. Pagination tests use scripted pages and never require a cloud login.
The generated `app/src/gen/discovery.json` keeps the demo's result limit aligned with the backend.
All Azure and AWS CLI calls, including Entra token acquisition and Azure Monitor reads, use `culprit-process` for
the subprocess bounds above and close stdin so a background CLI cannot wait for interactive input.

Azure, AWS and OpenSSH subprocesses share `program.rs`, including authentication and metrics calls. Resolution respects the
inherited PATH first, then standard user and system install directories on macOS, Linux and Windows (including
Homebrew, XDG user binaries, Windows installers and package-manager shims). Windows batch launchers use Rust's
native argument escaping. Only the child's PATH is extended, so desktop launches work without loading shell startup
files or mutating the application's environment. Relative PATH entries are ignored; a missing executable is an error,
never a lookup in the current directory. Custom install locations must be on the application's PATH.

SSH routing lives in `ssh.rs`. `ConnectionSpec.host` and `port` keep the database's identity; the runtime-only
`ConnectionTransport` supplies a dial address while retaining the route's owner. PostgreSQL/YugabyteDB use `hostaddr`,
MySQL/MariaDB use resolved IPs, and SQL Server dials the forwarding address separately from its TLS configuration.
Azure gateway redirects request another endpoint through the same route after the existing redirect checks.

Each dial owns a loopback listener from allocation through acceptance, avoiding a bind/rebind race. It accepts
exactly one database socket, which owns an OpenSSH `-W` child; an existing user-owned SSH master may be reused, but Culprit creates no
background master. `culprit-process` owns process groups on Unix and Job Objects on Windows, shared with cloud subprocesses.
Closing a database socket or dropping the last provider kills its owned SSH children, including proxy descendants.
Forwarding uses fixed buffers; stderr is bounded (`ssh.rs::MAX_STDERR`) and mapped to curated errors before a driver
receives EOF.
Closing stderr cannot discard pending database bytes. A client half-close drains the final response, with a short idle
grace period (`DRAIN_IDLE_TIMEOUT`) so a closed client cannot retain an SSH process indefinitely. Each `ConnectionEndpoint` owns its
attempt's diagnosis and cancels an unaccepted listener on drop; parallel dials cannot clear or inherit another error.
After the first database byte, protocol errors belong to the driver. Live routes per workspace and pending or
connected sessions per route and per workspace are capped (`MAX_ROUTES`, `MAX_ROUTE_SESSIONS`, `MAX_SESSIONS`); excess
dials fail before creating listeners or tasks.

Only SSH destination, optional port and identity-file path are persisted. Known hosts must already be trusted;
OpenSSH runs in batch mode, with agent/X11 forwarding and local commands disabled. Passwords and key passphrases are
not collected by Culprit; encrypted keys use the configured SSH agent. Saved route tests reuse database credentials
without changing the stored connection. Invalid route edits never persist, and unresolved routes never fall back to
direct database connections. The protocol providers retain normal TLS and cloud-authentication protections.

OpenSSH behavior: [`ssh -W`](https://man.openbsd.org/ssh#W),
[`ssh_config`](https://man.openbsd.org/ssh_config). Windows requires the optional
[OpenSSH Client](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse).

Pagination contracts: [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-pagination.html),
[Azure Resource Graph](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data).

## 1. Sources: what a provider reads

A built-in provider crosses two boundaries before Workspace installs it.

1. In the engine's `host/` package, [`EngineProvider`](../crates/culprit-provider-contract/src/lib.rs) names the
   driver, acquisition, plan and live result types. `Connect` opens that driver with the caller's read context.
   The host returns engine-specific values after the provider settles the read.
2. In [Provider Roster](../crates/culprit-provider-roster/src/bindings), the engine's `Projection` turns those
   settled values into native captures, plans and live state. The shared [`Adapter<E>`](../crates/culprit-provider-roster/src/bindings/adapter.rs)
   exposes them through the [dynamic provider interfaces](../crates/culprit-provider-roster/src/provider.rs).
   Core's [`adapter_capture`](../crates/culprit-core/src/adapter_capture.rs) checks capture construction here.
   [SQLite](../crates/culprit-provider-roster/src/bindings/sqlite/mod.rs) is a small example.

Workspace takes each [`ProviderDeclaration`](../crates/culprit-provider-roster/src/bindings/declaration.rs)
from its [generated registry](../crates/culprit-workspace/src/registry/hosts.rs). Registration stores a
constructor. Opening a connection checks its owner before any driver work. Provider Roster tests can use
Provider Roster's `test-support` feature to supply a driver or a read directly.

Pass the smallest interface the caller needs.

| Interface | What the caller can do |
|---|---|
| `ScanSource` | Identify and probe the engine, acquire a scan and check source shutdown. |
| `ProviderReads: ScanSource` | Read workload populations, locks, waits, stored plans, progress and change history. The [change reader](../crates/culprit-workspace/src/changes.rs) accepts this interface. |
| `QuerySession` | Inspect sessions, explain SQL and run interactive reads or bounded previews. The [catalog reader](../crates/culprit-workspace/src/catalog.rs) only needs this interface. |
| `Provider: ProviderReads + QuerySession` | Expose the complete session including optional writes, session actions and telemetry. [Workspace](../crates/culprit-workspace/src/registry.rs) installs it behind a single factory. |
| `TelemetryProvider` | Open a bounded source for a logical `TelemetryCollection` and discover resources and intervals. An interactive provider opts in through `Provider::as_telemetry`. |

Every engine host implements `source_shutdown`. The adapter forwards it through `ScanSource`.
A stateless adapter returns `culprit_protocol::SourceShutdown::Quiescent`. An adapter that retains
a session, worker or pending cancellation returns `Unconfirmed` until that work has settled.
An uncertain shutdown ends the operation and blocks replacement work until quiescence is confirmed. For lock details, a successful empty read means the provider observed no waiting
locks. The default `ProviderReads::lock_waits` returns `Unsupported`. The [live reader](../crates/culprit-workspace/src/execution.rs)
can still display the blocking chain with a note explaining why those details are unavailable.

Telemetry adapters own native identity, units, time semantics, paging and driver completion.
Scheduling, filesystem access and destination delivery belong to the host. An unsupported collection
must return an explicit error.

Each telemetry adapter has one `telemetry_source` method. `TelemetryRequest::Ordinary` carries the explicit
collection request. `TelemetryRequest::Profiled` also carries the admission for the selected route. Providers that
only support ordinary reads call `require_ordinary()` before opening a source. A baseline read that its engine
approves (`RecipeDescriptor::is_approved_baseline`) enforces that approval, and the registration takes the list from
the reads themselves. Only a provider of your own names them with `ProviderRegistration::with_profile_selectors`.
The registration checks the selected recipe, scope and authority before invoking the provider. The reader
retains that approval through dispatch and completion. Revocation still permits the original owner to close.

Shared telemetry identities are opaque native IDs with bounded, ordered qualifiers. Providers canonicalize their own
native values before emitting them. Interval descriptions declare admissible dimensions; common capture and recovery
validate those dimensions without knowing SQL Server replica groups. Measurements reference a query and optionally a
plan. Reference closure proves both exact definitions and their parent relationship; an unresolved required reference
cannot publish complete data. Missing CPU or other metrics remain absent. Metric values carry explicit units, including
page size. Cumulative statement totals are current point facts with reset evidence, not native interval aggregates;
unknown resets never authorize a delta. Destination schemas preserve these contracts without provider-specific field
interpretation. Provider extensions that retain native engine structures remain explicitly named.

For an incident, the native evidence contract owns identity, counter continuity, attribution and the details an operator can inspect. Scheduling, storage and replay consume evidence references and scope. A shared screen consumes measurements, labels and actions through its view contract. Adding an incident on existing evidence should require changes in the provider rule and its tests. If the change also needs an engine branch in the scheduler, archive store or shared screen, identify the missing contract and test it with a second provider. Keep source-specific detail available for drill-down and preserve existing persisted identities when moving a rule.

`CollectionDescription.partition` separates a source-owned target namespace from an instance-local observation.
The provider supplies a native member and process/counter generation; routing intent, replica role and observation
time establish neither. Latest local heads include the member, while exact native identities include its generation.
An unknown local member retains partial capture-scoped points, without stable definition/history identities,
latest-head replacement or durable incident continuity. Another member's baseline cannot revise an existing episode.
Focused follow-up binds both the original partition and native database updateability, including changes of role
without a process restart. On every engine, a follow-up completes and checks its main answer before anything optional
runs, so a later query that times out or is refused costs only its own part. The same goes for the live views, which
keep their sessions and say which part is missing. What an error costs is decided by
[`MissingReason`](../crates/culprit-protocol/src/activity/missing_parts.rs); an engine only says which errors its server
can go on after. A case keeps at most four answers, and each only for what no earlier one said, so a later answer never
costs a text that was there. [`KeptAnswer`](../crates/culprit-protocol/src/diagnostic_revision/kept_answers.rs) owns that
rule, and [`ChainReads`](../crates/culprit-protocol/src/activity/chain_reads.rs) decides which of them speaks for a
session. Two answers are never joined into one. Diagnostic manifests privately bind every original episode scope; both
analytical stores publish opaque scope references and restore them only from that authenticated manifest before receipt
verification.

Execution populations are separate from connected compute. `RuntimePopulationCatalog` carries source-owned native
alternatives and display messages; `NativeRuntimePopulationCatalog` retains the same facts without display labels.
`Workload.population` enters `MeasurementContext` before trends, differences or disappearance checks. Explicit scan
selectors own separate report-cache pointers. `ProviderReads::acquire_populations` supplies independent workloads from
one bounded acquisition. After native shutdown and the route recheck, Workspace composes the result against the
operation's admitted engine and roster before adding scan evidence or publishing reports.
The requested overview and each exact population keep separate report IDs and cache pointers. Discovery remains in
`Snapshot.runtime_populations` when no workload is available. No common consumer decodes a group ID or chooses one
by its label. Period comparisons retain their actual population, and finding/plan exports and verification address
the exact saved report rather than a later cache entry.

Snapshot index advice carries a separate `index_usage_scope` observation. `AllReadMembers` establishes the
read-serving population throughout the counters' recorded period, so an index without reads is unused.
`ConnectedMember` and `ObservedMembers` say only that nobody read it where the reads were counted. Unused-index and
usage-based overlap then report it as Low, name the place, ask to check the replicas, and carry no statement; the
advisor's cleanups do the same, and a native drop-index remedy has no statement either. `Usage` in
`culprit-checks` owns that distinction. Without a recorded scope nothing is said about reads. Catalog-proven
duplication remains independent. Every counted index may be new after a failed read of the earlier scans: the evidence
is insufficient then, so a finding reported before doesn't count as fixed.

Index contention and escalation comparisons retain the counter reader's native `source_owner` and known reset.
Per-index membership, ownership, generation and nonshrinking counters must match before table deltas are summed.
A separately pooled probe's uptime qualifies none of these facts. A digest without the retained native points
cannot reconstruct a delta from table totals. Raw positive counts remain context when that proof is missing.

`QueryStoreScope` separately binds plan-tuning facts to their runtime population. Unknown scope cannot supply
another group's impact, quiet-history or plan-forcing explanation. Plan mutation SQL also requires a known writable
management mode and includes the exact native group when scoped. Native database-wide index recommendations do
not borrow one group's workload costs or bypass the read-member cleanup gate. Native tuning observations retain
their scope in raw keys and both warehouses' physical receipt proofs. Standalone typed tuning readback uses the same
pure explanations without inventing a query-runtime join or current management authority.

Query-global compilation history remains independent of replica-group runtime. Comparable planning costs require
both matching observation periods and native population scope. Unscoped cached grant history keeps its positive
measurements without borrowing a scoped workload's query links, memory waits, costs or quiet-history classification.
Connected-cache actual plans currently carry no
execution-group proof, so scoped report requests receive a typed limitation before opening a provider. A native
query/plan ID alone cannot attach that measured execution or its table/workload context to another group.

A source can explicitly declare a plan-independent runtime cohort. The source owns which native dimensions
establish comparable populations; common analysis never strips native qualifiers to guess them. Exact query
references, cohorts and capture intervals bound plan comparison, and every original measurement key remains
available. Without a cohort, grouping retains exact plan references and all native qualifiers. A wait needs a
matching positive-runtime plan population. Unknown forcing remains distinct from an observed unforced plan.

Archived query history declares `QueryHistoryDescription.population_binding`: unknown membership, positively
unpartitioned statistics, or disjoint native qualifier tuples bound to exact catalog identities. Admission and
manifest reopening validate this frozen metadata; partitioned runtime and wait rows must match a declared tuple. The
source owns the dimension names and their meaning. `collected_evidence::analyze` verifies the complete capture
before selecting a population and returns independent analysis sections with one original evidence context.
Definitions and borrowed measurement rows are indexed once. Grouping retains the resolved execution population
even when a native cohort is shared. Unlocalized runtime read gaps withhold each group's denominator; unknown
membership cannot establish an unpartitioned workload. Warehouse receipt and recovery verification always cover
the original capture rather than a filtered proof.

The shared definition index can bind a runtime row to its own capture's SQL through exact authenticated original
parents, the resolved definition ID and full native query incarnation. This `Captured` association preserves the
independent database-namespace verdict; another capture still needs the existing namespace match. Missing bodies,
unresolved references and recovery previews cannot supply complete SQL. UI, CLI and MCP render the binder's bounded
result rather than repeating its association policy.

`QueryHistoryDescription.acquisition_owner` records the native observer independently of the historical data
namespace and execution populations. An acquired owner requires `SourceCompletion::QueryHistory`: its original
owner, read start, interval, wait semantics and layout facts must survive completion. Only fully drained runtime
rows may establish observed-window membership when the native catalog was readable but empty. Plain `Verified`
cannot bypass that completion. Acquisition ownership neither invents a global database incarnation nor authorizes
member-local investigation or collection cost. SQL Server history reuses its existing native context, Query Store
layout, decoding and paging for supported Azure and boxed SQL2022 profiles.

[`QueryIdGeneration`](../crates/culprit-protocol/src/query_history/owner.rs) says which state of its database the query
IDs of a history belong to. The engine's Knowledge finds it out. The ledger of the hours, the incidents of heavy
statements and failed runs, and their follow-ups all compare queries through it, and never by a database's name alone.
[`IntervalRecording`](../crates/culprit-protocol/src/query_history/recording.rs) says whether the source was recording for
the whole interval. If that isn't certain, the page of the hour isn't whole, and every rule that needs a whole hour does
without it.

The shared export boundary canonicalizes runtime UTC instants without changing their nanosecond value. Equivalent
offset or fractional spellings produce the same authenticated payload; oversized or subnanosecond values are
rejected rather than truncated. Opaque native generation timestamps remain unchanged.

Schedulers ask `TelemetryProvider::telemetry_intervals` for bounded pages of closed native history intervals. SQL Server capture
and discovery share `query_store::intervals`, including the boundary projection and decoder. Discovery fixes its server
timestamp on the first page and binds continuation to the requested window and logical/physical database identity.
Native interval metadata does not establish that all runtime or wait data was retained. `Workspace::discover_intervals`
uses the same durable source admission and native shutdown checks as scans and captures; a dropped discovery cannot
release uncertain database work to a replacement operation.

Interactive and background consumers share native declarations for equivalent evidence.
[SQL Server activity](../crates/engines/mssql/knowledge/src/activity) uses one metadata projection
and decoder with explicit visibility, database
identity, detail selectors and read budgets. Live projects these facts into sessions and can request idle sessions'
previous batches. Background activity first freezes a metadata-only baseline, including ordinary and short-lived
observed waits, without SQL payload or optional blocker walks. Source-supplied owner references stay in the same
native row. Later SQL enrichment verifies the session and request generations, database, native SQL handle
and statement offsets; a previous batch never becomes a current statement. While SQL Server compiles a batch for the
first time, and after the last statement of a procedure, a request has a handle but no current statement. The row then
keeps the handle as `code`, with the text of the whole batch or the name of the procedure. `RequestWork` keeps it apart
from a statement, so nothing joins it to a plan or to Query Store. Once the same request names a statement with that
handle, its incident goes on. Native local datetime values remain
opaque identity tokens, while observation times are UTC. A joined request takes precedence over a later absence
probe: DMV reads are not atomic, and ended statements remain unavailable through the enrichment guard.
[Query Store](../crates/engines/mssql/knowledge/src/query_store) shares native runtime and wait
relations, strict decoders, definition
identities and complete bounded payload reads. Interactive summaries, timelines, period comparisons and plan variants
remain database-side projections; background capture keeps one row for each plan, outcome and replica of an interval,
and for waits also for each category. For some minutes after an interval closes, Query Store returns such a row in
several parts and later combines them under one of their row numbers. `query_store::fragment` therefore knows a row by
what it counts, never by its number, and adds up the parts before export. A page ends only between two plans, so its
row limit bounds what the reader holds. Counts and totals add up, averages weigh by executions, and the deviation is
the exact one of all executions; a statistic that the parts can't give is unavailable. When wait rows can't be added
up, the capture keeps its runtime rows and ends with `waits.capture` set to `unavailable`. Native
layout detection handles optional statistics without treating timeouts as schema fallback. Both consumers keep
native unknowns, units and fractional timestamps. SQL text stays private for interactive use and is redacted for export.
An interactive scan freezes a bounded native interval population before reading runtime statistics. Waits, timelines,
plan variants and runtime costs share that population and reader. A final native metadata recheck supplies precise
observation bounds; retention gaps, changed membership or an uncertain terminal read invalidate the workload rather
than supplying a different source's denominator. Outcome and log-volume sufficient statistics come from the original
summary rows. A reset can preserve native identity, interval and execution count while replacing the executions;
later rows cannot replace that original cost population. Mutable open intervals are still separate native
observations, not an atomic snapshot. Compilation history retains its independent lifetime.

A successful empty replica catalog does not establish an unpartitioned workload. When the existing bounded,
fully drained all-group summary positively observes native execution-group IDs, the reader can retain those IDs
as `ObservedWindow` membership. Roles, physical members and complete inventory remain unknown. Every selected
group reuses that one summary, with final database, window, layout and catalog checks before results become usable.
The empty-catalog route uses seven source dispatches; failed catalog reads and empty runtime observations do not
authorize this route. Preparation preserves incomplete coverage rather than treating an unreturned group as idle.

The bounded compilation reader also retains its exact native records in `CompilationSnapshot` after confirmed
native shutdown. Core's native compilation view serves scans, archive analysis, CLI, MCP and the Health
panel. Read clocks, native lifetimes and source outcomes remain separate. Counts and compile-memory measurements
do not identify a current compiler or allocation owner; invalid evidence cannot produce a derived report.

Query Store page-server statistics reuse the same native metadata, runtime projection and decoder for scans and
capture. Native means/deviations remain floats; last/minimum/maximum retain exact bigint counts of 8-KiB
pages. A derived plan summary in a scan never invents a representative last execution or pooled deviation. These counters
establish neither local-cache misses nor page-server latency. A shared definition index links compilation and
runtime evidence only by the original logical database and full query incarnation; missing or changed identity
withholds SQL without discarding independently valid counters.

Local completed-capture attachment uses the existing Outbox owner and one canonical manifest/journal/body
verification pass. `CompletedCaptureScanInput` has an independent row/byte/deadline budget; cancellation joins any
started worker. The SDK authenticates the capture before creating a scan provider and attaches its unchanged
originals after native shutdown, before analysis and persistence. This explicit action does not schedule source
collection or grant native cost approval. Cached runtime keeps its exact native database-incarnation guard;
clerk allocations retain their independently captured shared-instance scope without borrowing the current
scan's database, member or clocks.

With the collector feature, embedders select a `ScanAttachment` and call `Workspace::capture_local_scan`,
give `LocalCaptureScan::request` to an `OutboxLocalCaptureReader`, and pass the opaque result to
`LocalCaptureScan::attach`. The lookup checks the journal and manifest against the same saved connection id and
generation. Attachment rechecks that binding, the analysis kind, the admitted engine and the current route before
opening the provider. Receipt-based single and plural scans use the same binding alongside each exact attempt.
Renaming or editing a row requires fresh originals for scans. A trusted local lookup by saved id alone can still
inspect historical captures. The collector-free host accepts opaque views from an explicitly injected
`LocalCaptureReader`. Ordinary scans do not discover captures or acquire clerk data.

Selected-database performance-counter originals use that same attachment owner. The saved connection associates
an original capture with the report; it does not prove continuity with the current scan's database or member.
The snapshot's `database_performance_counters` retains either the unchanged `CapturedOperationalRead` or a typed
unavailable marker. Analysis keeps selected-database and shared-server reports in separate collection entries,
with explicit native populations, original bounds and independent source outcomes. A read that doesn't hold up stays
in the scan. Its section says that it's unavailable, and a shared copy withdraws it. These historical inputs never
enter workload grading, query joins or the shared-counter sample vector, and no check judges by them.

Cleanup explanations consume existing typed retention populations or native operational facts. SQL Server retains
PVS and oldest-transaction facts through separate `CleanupSnapshot` reads, with independent acquisition bounds;
PostgreSQL keeps its existing `RetentionSnapshot` once. One pure cleanup view serves scans and both warehouse
readers. Positive retainers survive missing qualification metadata, while complete-boundary claims require native
visibility, declared horizon coverage and comparable distances. Database capture admission rejects foreign or
unsupported holder scopes. Session context, native transaction numbers and separate PVS reads never establish
an originating SQL owner by themselves.

Deadlock history uses one bounded native event reader and the existing graph parser. A deadlock has one ID, wherever
somebody reads it: in a scan, in the collector or in a file. Each engine's decoder says in a `DeadlockIdentity` by which
numbers and times the server itself knows it, and Model makes the ID from that. Everybody may see an ID, so no value,
statement or lock key goes in. The place in a file or a buffer isn't part of it either. If one read finds the same
deadlock twice, a number keeps the two rows apart. Whether an event is still there unchanged is shown by a digest of
everything that was read, which never leaves the reader. Somebody
who asks for recent deadlocks gets them from the files of system_health in the same small steps as a collector, and the
answer says what it leaves out; Azure export reads an explicitly configured, bounded
database-scoped deadlock ring buffer through the same native reader and
rechecks exact event membership before completing a capture. The files of system_health only grow, so their export goes on
from the last position and rechecks the server and the configuration instead. A recipe declares how late its events can
reach the source, and the schedule covers that time once more. Unknown retention remains explicit; a complete bounded
read never proves that no earlier events were lost.

[SQL Server resource evidence](../crates/engines/mssql/knowledge/src/resources) belongs to Knowledge. Retained history, selected timestamp windows and
latest-sample reads share a native field projection and decoder, retaining units, replica role, scope, unknowns
and fractional timestamps. The scan projects the same samples into its resource timeline and pressure summary,
without a separate aggregate query. Its resource read has its own bounded owner and coverage, so another collector's
failure cannot erase readable resource evidence. Collection adapters own export pagination, verification and the
primary-replica capture policy; native reads preserve secondary replica identities. Workload admission consumes the
same latest-sample facts and treats stale, future or unavailable pressure as unknown.

[SQL Server’s read session](../crates/engines/mssql/provider/src/read.rs) owns bounded native work, cancellation acknowledgement and transport lifetime.
Only fully drained, confirmed quiescent statistics clients return to the provider's existing connection pool.
Optional detail failures preserve metadata with explicit unavailability; incomplete metadata, exhausted budgets
and unconfirmed cancellation cannot publish a fresh observation.

`culprit-collector` owns capture budgets, cancellation, selected-stream validation, reference closure and
artifact completion. The requested collection determines its streams. Native intervals, timestamp windows and
current activity have distinct typed range identities. Resource metrics carry stable keys, scope, units, aggregation,
native period and limit basis. A sample, a cumulative counter and an event each need their own evidence contract.

With the `collector` feature, Workspace supplies authenticated sources through `SourceFactory` to the
[native collector](../crates/culprit-native-collector/src/collector). That package binds the native request,
manifest, investigation and recovery types to Collector Host, validates native evidence and chooses diagnostic
and synthesis work. The
[capture repository](../crates/culprit-workspace/collector-host/src/outbox/repository.rs) owns the SQLite
connection, capture tables, revision ordering and retention pins. The [participating stores](../crates/culprit-workspace/collector-host/src/outbox/records)
own their respective diagnostic, qualification and synthesis records. A read view supports preflight. A
transaction-scoped write view lets each store enroll its records and pins with the allocated revision.
The journal checks the combined charge before committing. A failure rolls back the enrollment and revision
together. Each store declares beside its tables what a row charges. Triggers keep the
[totals](../crates/culprit-workspace/collector-host/src/outbox/repository/charges.rs) in the transaction that writes the
row, so the check takes as long for 8,000 captures as for ten. Cold replay checks the current retirement generation,
controller version and retained byte charge before it promotes cached evidence to pending work.

Resolved credential interfaces live in `culprit-protocol` and are re-exported by `culprit-auth`.
The latter owns secret-store, command-execution and interactive sign-in contracts. Azure workload/managed identity
and Microsoft Entra device-code/CLI authentication live in `culprit-auth-azure`; AWS CLI and IAM database tokens live
in `culprit-auth-aws`. Both token providers implement one typed request containing engine, host, port, username and
optional region, and return the token with any resolved principal. Connection consumers do not parse cloud tokens or
choose IAM signing inputs. These crates receive secret-store and command-runner interfaces. Workspace owns keychain access,
password environment references, executable discovery and cancellation of owned process trees. Native database and
telemetry adapters receive resolved credentials or token-provider interfaces, never a concrete Azure/AWS credential.
The unattended source path never falls back to interactive sign-in. Azure credentials retain bounded per-audience
caches, single-flight refresh, rotating assertion reads, fixed identity endpoints and database-host validation.

`culprit_model::Secret` implements none of `Debug`, `Display`, `Serialize`, `Clone` or `Deref`, and `never_implements!`
stops the build when somebody adds one. So Rust rejects a derive that needs one of those traits on a stored secret. The
three owners of a driver's configuration say the same about `Debug`, because the configuration holds the password in plain
text. Only the methods of `Secret` hand out or copy the value. `dev/budgets.py` counts their calls for each package, and
refuses a credential that is kept in another type. A type that hands a secret on under a name of its own isn't seen.

`collector_service` asks its host for saved connections, providers, approvals and workers through
[`SourceHost`](../crates/culprit-native-collector/src/collector_service/host.rs), which
[Workspace implements](../crates/culprit-workspace/src/source_host.rs). The service selects named credential
profiles independently for source access, recovery storage, warehouse queries and ADX staging uploads. Explicitly reusing a profile shares its credential owner; different profiles never
inherit another role's identity. Offline validation checks references and credential kinds without acquiring tokens or
reading passwords. Delivery-only startup does not resolve the source profile.

`source_credentials` binds each saved connection to a profile. `Workspace::with_connection_tokens` supports the
same independent ownership for embedders. Authentication lifecycle dispatch uses `DatabaseAuthentication`; Entra
sign-in, cancellation and sign-out stay in the native Azure adapter. AWS profiles own IAM signing and expiring
access-key exports. Workspace supplies bounded native command execution and secret storage.

`culprit-cloud` defines independent `DiscoveryProvider` and `MetricsProvider` roles. Its Azure and AWS adapters receive
command, bearer and HTTP interfaces. Workspace supplies those transports and a private filesystem `MetricsCache`,
then registers the adapters. Workspace can replace discovery, metrics and authentication providers independently.
Native resource metadata is opaque outside its metrics provider; cached metadata is bound to that provider's ID and
the connection identity. Pure assessment remains in core, and no cloud adapter acquires database connections.

Recovery uses a runtime `RecoveryProvider` registry, native option values and a `CredentialResolver`. Its generic
`ObjectRecoveryStore` runs the conditional-object commit protocol over an injected `ObjectTransport`; native Azure
and S3 adapters share the bounded worker bridge, exact stream completion and file ownership rules. Warehouse
composition never selects recovery. See [Background collection](collector.md#recovery-providers) for registration,
profiles and native fixture coverage.

`CollectionSelection::Activity` acquires native metadata; analysis policy does not filter that baseline.
`ActivitySnapshotDescription` declares source bounds, point timestamp, population, measured scope, native/retained
row counts, optional native epoch and coverage. Provider adapters use the same native projections and decoders as
their other consumers, excluding optional SQL and owner investigation before persistence. A capped prefix or hidden
population can retain positive rows with partial coverage. Successfully sealing that input does not establish
absence, health, a complete event history or coverage of system/parallel/distributed actors outside its population.

The source-independent diagnostic worker consumes sealed native inputs after native ownership has settled. Core's
pure observer selects symptoms under an explicit `ActivityPolicy`, references exact original row receipts and
retains episode lifecycle separately from analysis status. Recovery can precede diagnosis without erasing historical
analysis debt. Revisions are separate operational facts; the full working-set checkpoint and input acknowledgement
commit atomically in a derived capture. There are no inline blocker, activity-incident or activity-checkpoint streams.
Missing or partial observations preserve uncertainty. A read only says what it lacks to show an end (`ReadLacks`), and
[`UnseenEnd`](../crates/culprit-protocol/src/diagnostic_revision/unseen_end.rs) keeps since when. After
`following::UNSEEN_FOR`, the incident ends without a proof. The same goes for a database that nobody reads, and for a
server that nobody reads because another one answers for its database. The fleet knows both
([`unobserved`](../crates/culprit-native-collector/src/collector/fleet/unobserved.rs)). It gives up a server only after
its connections have missed it for as long as their schedules allow (`FleetSchedule::longest_silence`), which is also
when the status calls a read late. Absence-based recovery is scoped to the native source, epoch, population and
measurement scope; what a different native epoch no longer shows doesn't resolve the old source.

[`IncidentRecovery`](../crates/culprit-protocol/src/diagnostic_revision/incident.rs) says for each kind of trouble what
ends it, and the engine that records it answers. A moment, such as a job that failed, is over when it opens. Something
that lasts ends when a complete read no longer shows it. For that kind the engine also says what a restart of the server
does to it (`AfterRestart`). Sessions, locks, transactions, workers, queues and memory lived in the old process, so they
are over. What is on a disk or on another server goes on, and the next complete read confirms or ends it. So does a wait
for the lock of a transaction without a session (`ActivityWaitOwner::has_no_session`), such as a prepared one, because
both come back with the server. The new process is asked about it once one of its own polls shows who waits now. The
proof of a restart is a later start of the same server, which the capture carries in
`StateSourceCoverage::server_started_at`. A connection that fails or a source that can't say when its server started
proves nothing. If the same trouble is there again in the new process, it's another incident.

A failed job (`IncidentRecovery::FailedRun`) is a moment whose server also records the good runs. The engine names the
work and its good runs row by row (`OwnIncidents::work`), and Protocol alone decides when a failure is news: the work went
well since the last failure, and that one was at least 12 hours ago. The list of a busy server reaches back an hour or
two. So the checkpoint remembers the last failure and the first good run after it for up to 64 jobs (`FailedWork`). If
there are more, the one with the oldest failure goes first. A job that a complete list no longer has leaves at once, and
after 48 hours each one does. If nobody knows whether the work went well in between, the incident goes on and says so
(`has_gap`).

A read that has no room for a whole log keeps its newest entries and says since when it has all of them
(`UnreadLog::Before`). If it brings no time of the incident that was known, there may be others that nobody read. The
incident then says "at least" so many times and names how far back the log was read (`Moments::read_back_to`). A
deadlock doesn't, because others take part in each one, so each one is an incident of its own.

Some servers only have a running total, so nothing but two reads that follow each other shows a trouble. The engine
declares which of the two kinds it is. Errors, refused connections and write conflicts are moments: they happened between
the two reads (`MomentTime::Between`), and later growth that reaches the limit is the next time of the same incident. A
statement that got slower and a purge that falls behind last (`IncidentRecovery::Compared`). Each further pair of reads
says whether that's still so, compared with what was usual when the incident opened. A pair that can't tell, for example
after a gap or with too few runs, leaves the incident uncertain. The report and the proof name both rows
(`compared_with`), and the archive compares them again before it accepts an incident.

After a failover another copy of the database answers, and its name is new. It proves the same if three things are true:
it's the same database by its identity, both copies said that they were the only one that takes writes
(`StateSourceCoverage::only_writer`), and the collector began the read of the new copy after the one that saw the trouble
last. That order is the collector's own (`CaptureIdentity::was_taken_after`), because the two servers have two clocks and
the new one can have run beside the other for days. The proof carries the time of the first read, as nobody knows when
exactly the copy took over. Only an engine that never has two writable copies, and whose failover ends every connection to
the copy before, may say the second. SQL Server says it for Hyperscale, beside the sentences of Microsoft's documentation
in [`replica.rs`](../crates/engines/mssql/knowledge/src/replica.rs). A copy that is only read proves nothing about the
writable one, and the other way round.

One-off page-wait investigations use the existing durable fleet scheduler, resource admission and cooldowns. Periodic
work takes precedence; a focused attempt must fit its start window, native deadline, shutdown and resource gap before
the next periodic deadline. A fresh baseline binds the selected saved route to its native source, epoch and population.
Authentication uses the same frozen saved metadata and cannot start native work after admission expires. The capture
owner returns native settlement independently of success or failure; interrupted ownership remains unconfirmed after
restart. A built-in recipe runs automatically only under a built-in safety policy or a measured source-cost approval.
The policy rests on what the read cost a real server. A script in `dev/` measures that on a server of its own at several
sizes, and writes the worst run into a file beside the engine's reads, with the fingerprint of the statements and with
where and when it was measured. The engine's own test compares the file with what the read sends today through
[`measured_cost`](../crates/culprit-protocol/src/measured_cost.rs), so a changed statement needs new numbers. A `null` is
no gap: a question about an open incident is measured beside the load that causes it, which writes too, so nobody can say
how much of the server's log or pages the question used. An incident's next question starts once the last one has its
result, was refused or used up its one chance. It doesn't wait until the archive has confirmed that result.
Per-template read accounting retains the original owner's typed stop request separately from final native settlement.
For example, a byte limit remains visible when cancellation is unconfirmed. Native errors and abandoned guards do not
establish an original stop request; an unknown cause stays absent. Unconfirmed ownership keeps admission fenced even
when the stop cause is known.

`Workspace::monitor_activity` owns a single-target loop, cancellation and bounded failure backoff. It schedules the
next poll after completion, at least one minute later. It invokes that same worker and reports active and uncertain
episode counts only for a checkpoint matching the exact sealed native input, separately from native coverage.
Outbox admission still precedes native work. This loop does not implement fleet fairness, shared-pool budgets,
pressure suppression or remote delivery. The source has no knowledge of polling cadence or incident persistence.

A captured observation records its structural family, such as a snapshot or activity frame. Its optional
`EngineFact` scope carries the native evidence needed to interpret it. The publisher dispatches on that scope,
and the engine projector selects the fields safe to publish. A source-read header keeps the focus key and
execution context. The scope identifies the question and binds the result to the original evidence.

A shared dataset needs two providers that collect measurements with the same meaning. Native datasets and
questions carry their engine in the saved representation. The warehouse keeps a scalar dataset name, such
as `settings` or `mssql.suspect-pages`. PostgreSQL and SQL Server share the readable-secondary recovery
question. Both bind a later observation to the original reader. Each retains its own evidence for a
relation-lock holder or a redo blocker. MySQL's metadata-lock answer binds the original request to the
exact observed cohort, including a verified empty cohort when the request ended.

The selected `ProviderRegistration` binds one native factory to its source-owned telemetry recipe catalog.
`Workspace::with_provider(engine, registration)` selects both together for an admitted engine. It rejects
a second registration for that engine. An empty runtime catalog declares no telemetry support.
`workspace.connections().telemetry_recipes(connection)` reads saved engine metadata without constructing
a provider, resolving credentials, attaching SSH or issuing native reads. The Workspace registry
selects built-in registrations behind their Cargo features. Every built-in provider's public static catalog comes
from the same registrations that dispatch its native readers; shared-resource discovery also uses those registrations
where supported.
The shared Core validator bounds catalogs and rejects invalid descriptors, duplicate IDs and overlapping
selector/subject ownership. Collector-derived diagnostics cannot be advertised as a native recipe. A declaration
establishes neither native permissions nor production work-cost qualification. Descriptors apply source-owned clamps
to the validated protocol ceiling; actual requests intersect that envelope with their caller's limits. Caller defaults
remain defaults, so a catalog cannot silently turn a 500-row default into a hard ceiling for larger valid requests.

A measured investigation receipt names an exact reader version/revision, native scope, tested budget and native-cost
artifact. The collector authenticates that artifact's manifest membership and row receipt before the selected
registration's pure verifier interprets it. Settled client timing and row accounting alone do not establish native
CPU or I/O cost. The tested budget must fit the current caller and recipe unchanged; reducing it does not inherit
the original experiment's qualification. Queue deduplication is per episode/stage, independent of later baselines.
The capture manifest owns admitted recipe, budget and qualification lineage before authentication starts; native
source observations own only native facts. The capture owner returns its allocated attempt independently of success
and explicit source settlement, with an exact manifest digest when available. Immutable diagnostic revisions retain
admission and attempt events through the existing recovery pipeline; checkpoints hold only the latest event digest.
The CAS owner authenticates each original question and permits a changed digest only with its corresponding full event.
Failed native prefixes remain incomplete. An uncertain shutdown can be recorded without releasing source debt.
The warehouse projection includes approved identifiers, outcomes and recovery references without private targets or SQL.

The package layout distinguishes independent extension roles:

| Directory | Role | Examples |
|---|---|---|
| `crates/engines/<engine>/provider/` | Databases being analyzed | `culprit-postgres-provider`, `culprit-mssql-provider` |
| `crates/telemetry/` | Analytical destinations | `culprit-store-adx`, `culprit-store-clickhouse` |
| `crates/recovery/` | Private object recovery transports | `culprit-blob-azure`, `culprit-blob-s3` |
| `crates/culprit-cloud/` | Cloud discovery and metrics adapters | `culprit-cloud` |
| `crates/authentication/` | Credential interfaces and native authentication | `culprit-auth`, `culprit-auth-azure`, `culprit-auth-aws` |

The [ClickHouse database provider](../crates/engines/clickhouse/provider) reads the database under
analysis. The [ClickHouse store](../crates/telemetry/culprit-store-clickhouse) receives analytical
data independently. Workspace's `evidence` feature owns query-only warehouse assembly. The explicit read-only compositions
`warehouse-adx,evidence-azure` and `warehouse-clickhouse,evidence-s3`, with default features disabled, include no
Collector, source provider or built-in authentication adapter. Hosts inject named credential interfaces separately.
The `collector`, `store-adx`, `store-clickhouse`, `recovery-azure` and `recovery-s3` features enable the independent
writer composition. Default desktop and standalone MCP graphs contain no Collector, store or Blob transport;
MCP can receive an injected incident reader without enabling those dependencies. The full CLI composes both stores
and both recovery providers. ClickHouse plus S3 has no ADX or Azure Blob dependency. Shared native admission and
durable ownership live in `culprit-read`, so scans and fleet captures use one guard without importing fleet runtime.
`python3 dev/check-boundaries.py` verifies normal/build graphs for defaults, selected readers, and writers separately;
test/dev dependencies are not runtime dependency proofs.

```mermaid
flowchart LR
    DB[Database providers] --> READ[Shared native reads and admission]
    DB --> CORE[Snapshots and telemetry facts]
    WORKSPACE[Workspace composition] --> AUTH[Credential interfaces]
    AZURE[Azure and Entra authentication] --> AUTH
    AWS[AWS authentication] --> AUTH
    WORKSPACE --> DB
    WORKSPACE --> COLLECT[Collector capture, recovery and delivery]
    WORKSPACE --> EVIDENCE[Evidence contracts and verification]
    COLLECT --> EVIDENCE
    ADX[ADX store adapter] --> EVIDENCE
    CH[ClickHouse store adapter] --> EVIDENCE
    BLOB[Azure Blob transport] --> EVIDENCE
    S3[S3 transport] --> EVIDENCE
    ADX -- write feature --> COLLECT
    CH -- write feature --> COLLECT
    BLOB -- write feature --> COLLECT
    S3 -- write feature --> COLLECT
    CLOUD[Cloud discovery and metrics adapters] --> AUTH
    WORKSPACE --> ADX
    WORKSPACE --> CH
    WORKSPACE --> BLOB
    WORKSPACE --> S3
    WORKSPACE --> CLOUD
```

`culprit-evidence` owns logical analytical schemas, envelopes, payload recovery pointers, canonical digests,
receipt pagination and publication proof checks. The Collector owns bounded encoding, write scheduling, mutable
recovery obligations and publication. Each store maps logical fields to its own physical types and
owns native DDL, writes, membership audits and typed readback queries. ADX's nullable-string presence columns and
100 ns timestamps are native policies; ClickHouse uses `Nullable(String)` and `DateTime64(9)`. Schema fingerprints
include normalization, preparation and physical representation, so a contract cannot be adopted by a different store.
Canonical revision and complete/current-set policies are shared; each adapter renders its query dialect and executes
it in an owned native fixture. Push-only metrics/APM endpoints cannot claim this warehouse readback contract.

`culprit_evidence::analytical::evidence` owns read-only capture reconstruction over injected warehouse queries and
independent recovery proofs. It verifies publication, exact membership, normalized projections and native receipts
before exposing typed records. Both stores share that reader; source coverage remains distinct from successful
retrieval. Incomplete SQL/plan previews and precision absent from a store remain explicit recovery requirements
by default. An explicit recovery-payload budget allows the same reader to verify complete native batches from
the matching recovery store and reconstruct those gaps. Object and cumulative whole-batch byte limits are separate
from warehouse and proof budgets; Workspace owns one deadline and cancellation for the entire read. Missing
publication, warehouse rows or projection proofs remain gaps. Native unavailable values remain unavailable.
An incident's revision has a public form, `culprit_protocol::diagnostic_revision::PublishedRevision`. Core makes it in
`telemetry::publication::published`, the archive stores it, and `archived_revision` reads it back with the same type. It
names what only the private original has. A window needs no original for it, unless the row is damaged or was too large.
The digest of the row proves the public form and says nothing about the original, so a reader calls a revision
authenticated only after it opened the original and both say the same.
Read metrics retain native recovery objects and bytes in both raw captures and derived analysis contexts.
Object definitions use that same reader, payload inventory and native-version verification as operational facts.
The `collected_resources::cached_plans` consumer reuses point-capture validation and existing source-owned parsers;
it has no source factory or authentication dependency. Native format availability and authenticated-source parser
selection live in the plan dispatcher, including plain PostgreSQL-shaped Yugabyte plans. An engine whose server keeps
statements together with their plans answers [`OwnCachedStatements`](../crates/culprit-protocol/src/own_cached_statements.rs):
which statement it is, its text, its plan and the plan's format. SQL Server scans and
archive analysis share strict native statement selection and original module binding. Derived plans retain insights
without duplicate SQL/XML or executable changes that require current schema, indexes and settings.

A row that differs from its proof costs only itself. [`damaged.rs`](../crates/culprit-evidence/src/analytical/evidence/damaged.rs)
tells a damaged row from a fault that ends the read, such as a store that can't be reached. A list leaves the row out and
names the gap as `DamagedRows`: how many rows, and from when until when. Each kind of list has this gap, and the CLI, the
app and the tools for agents word it with one sentence. A read that asks for one saved thing by its ID still fails if
that thing is damaged.

A read of one capture names each damaged row with its batch and its place, and it shows the other rows. If it may open the
recovery store, it takes the original from there. The row that says that a capture has arrived only repeats the manifest,
so if that one is damaged, the read names the whole capture as damaged, takes those facts from the manifest and still
shows every row that has its proof. A damaged manifest ends the read, because nothing else says what was written.

`culprit_workspace::evidence::EvidenceRuntime::evidence` composes a query-only `EvidenceService` from independent warehouse and recovery
credentials. Its configuration has no source connection, fleet inventory, staging target or writer policy. Reading
a committed range neither acquires collector ownership nor changes remote history. Cancellation and the read
deadline bound the caller's wait; native transports retain their own request lifecycle, and a dropped caller does
not establish remote query cancellation. ClickHouse's query transport has no insertion method; its ingestor owns
`WritePolicy`, and destination identity depends on the endpoint and database rather than insertion quorum.
An `EvidenceSession` bounds related captures with one cumulative warehouse/recovery allowance and absolute deadline.
Selected manifest rows are charged even when publication or returned rows are missing. A failed read closes that
session because its incomplete metrics cannot authorize a retry. Focused page analysis can accept the authenticated
original Activity capture through this route; maintenance and page waits share one frame validator and exact receipt
builder, with no source-database dependency or reconstructed session ownership.

The optional Workspace `collected_evidence` consumer adapts one authenticated query-history capture to the existing
pure pipeline. It joins exact native references within that capture, weights interval statistics by execution
counts, and withholds workload shares when runtime membership or totals are incomplete. Its public result retains
native inputs, limitations and archived-telemetry provenance rather than exposing the internal snapshot adapter as
a current server observation. It needs no source provider or credential. Missing schema/settings/server facts lock
their assessments and withhold executable fix SQL while preserving supported findings and verification.
Native wait categories are interpreted through the bounded, authenticated vocabulary declared by the source.
Unknown categories remain unknown, and workers, CPU, compilation and memory waits stay distinct.
Current capture configuration does not qualify historical coverage or invalidate retained positive observations.

`collected_resources::{memory_failures,native_failures}` adapt authenticated shared-resource snapshots to the same
pure retained-failure explanations used by scans. They require the explicit dataset and matching source coverage, keep
capture-local positions rather than inventing occurrence IDs, and distinguish missing warehouse rows from native
source loss. The result references its original rows without duplicating diagnostic JSON or constructing a database.
`collected_resources::request_memory` and MySQL's own report about the memory of its sessions explain two distinct
native participant families through shared proof admission, source qualification and presentation contracts. Execution reservations retain their native
request/statement association; tracked session allocations retain an independent current-event clock and do not
become grants, process RSS or database demand. `MemoryParticipantsReport` carries small exact native references so
the UI finds original facts without hashing identities or relying on row ordering. Strict `ObservationBounds`
validation is shared by native wrappers and authenticated readers. Unknown source visibility and lost warehouse
rows remain different conditions.

The shared request-memory interpretation qualifies request context over the entire supplied population, including
negative session-generation evidence from MARS peers. UI and MCP adapters select only its exact `qualified_request`;
they do not repeat lifecycle policy or recover SQL from an unqualified row. A positive reservation with the same
qualified request's coordinator output wait has a typed mechanism selected through the owner's wait semantics.
It establishes neither a client/network fault, an oversized grant nor exclusive responsibility for another
request's wait. Raw reservation, resource and wait values remain independently available.

Page-wait captures follow the same proof admission and pure-view boundary through
the collected-resource projection and Core's native page-wait view. `PageWaitSnapshot` preserves the source and UTC
read bounds even when no coordinator request is visible. Each original waiting request and its native resource
remain the owner of their raw facts; `PageWaitReport` contains small references for presentation. Native mapped
targets require qualified request/database scope, while unresolved observations retain their original unowned
context. Mapping a current page, table or index never establishes the transient latch holder or the statement
that allocated the page. SQL Server reuses its activity reader and source-pressure admission; no generic consumer
decodes SQL Server page addresses or opens a database to explain an archive capture.
The provider decodes an observed page address; shared validation requires its database, file and page numbers to
match the mapped header. Native database/file incarnation identities remain separate, opaque qualifications.
Native header mapping is independent from before/after request and wait rechecks. The originally observed waiter
survives a later ended wait or changed requester; native statement and plan references require their own matching
checks and source authority. Checks are bounded by the capture's clocks. Missing header-version data in SQL Server's
explicit `LIMITED` mode does not manufacture a version or erase independently qualified numeric page/catalog facts.

`StatementTemporaryWork` gives statement I/O, internal-table creation and weighted space-use observations distinct
types and units. Native readers own their projection once for scans and counter export. Typed runtime metric keys
carry those meanings through both warehouses; generic analysis never branches on an engine name or native-key
prefix. Shared `temporary_work` explanations serve the scan and `collected_resources::statement_work` point view.
Unknown measurements remain distinct from native zeros, and point/reset metadata never becomes an invented interval.
Temporary totals alone establish no elapsed-time contribution, allocating operator or required memory setting.
They cannot hide an independently evidenced sort, large result or costly query.
MySQL scans and background collection share one bounded metadata reader for its retained error-log buffer. They
omit free-form messages and keep connection IDs distinct from Performance Schema thread IDs. A bounded prefix of
that buffer can omit newer records; successful retrieval establishes neither a complete incident history nor the
database or query responsible for a recorded resource failure.

`native_logs` analyzes a supplied log file without opening a workspace, resolving credentials or querying a server.
Each engine names the formats of its own logs and decodes them through Protocol's `OwnLogs`. `native_logs` opens the
file, keeps to the limits and builds the report without naming an engine. The parsers, safe native observation types
and pure explanations are shared with other consumers. Byte, record and field limits preserve valid observations while
reporting parse gaps. A file digest identifies the supplied bytes, never a server or incident. Native clock
qualifications and process/session identifiers remain distinct from the local read bounds; a database label in a
record does not bind it to a current database. The login, application and host stay, raw messages are omitted,
statements are redacted, and deadlock graphs require supported native edges forming one closed cycle.
Recorded worker waits are accumulated native durations, not exclusive portions of statement elapsed time. Keep their
totals when parallel workers overlap, including when the sum exceeds elapsed time. A mean divides that recorded total
by its matching execution count; it identifies neither a particular slow execution nor the longest execution's wait.
Category totals and query totals can be independently captured. Timed query rows retain their measured durations
without claiming a percentage of a different population. Native activity-sample shares retain their own common
sample denominator.
PostgreSQL's executor adds parallel worker buffer timing to the leader's measured I/O, independently of the leader's
execution timer. Subtracting that I/O from execution time cannot establish CPU or unclassified time. The provider
retains measured I/O alone; scans, collected analysis and wait views never manufacture the remainder.
Table references and overlapping statement lifetimes do not establish a common lock resource or blocker. Keep these
observations as investigation context until native request/resource evidence supports a causal relationship. Index
lock counters alone do not authorize an isolation change or forced transaction rollback.

Capture and outbox code have no ADX or Blob dependencies. Destinations consume immutable validated evidence and keep
their registration, authentication and delivery state separate from database providers. Adding a destination must not
add branches to native readers or change logical measurement IDs. RecoveryStore and TelemetrySink contracts separate durable commit from analytical acknowledgement. Dispatch accepts a
CommittedRange issued after a fenced recovery-store commit. Exact distinct row keys, payload digests and critical-field
validity establish a VerifiedRange before publication; publication visibility is checked separately. A persistent
delivery journal records physical attempt identities before effects, atomically applies delivery hints with poll
cursors and bounds reconciliation after status expiry. Retrying preserves source observation, batch and record IDs.
The tests run it over local files, including process exits around commit, dispatch and publication. They do not
establish Blob durability, cloud authorization or managed ADX ingestion.

`ObjectRecoveryStore` implements recovery over an injected object transport. Native recovery adapters receive explicit credential interfaces and own bounded HTTP workers. An ETag-conditional root update commits the immutable
manifest and stream checkpoints together. Range and sequence indexes follow that commit; a later commit repairs
the preceding head's indexes first. Recovery freezes its traversal boundary and verifies object lengths and SHA-256
at EOF. Namespace creation and ownership acquisition are explicit; an expired timer never authorizes takeover.
Azurite and scripted failures exercise conditional writes, interrupted acknowledgements, stale owners and truncated
downloads. Effective Azure RBAC, networking, storage guarantees and managed ingestion require separate live validation.

`OutboxDelivery` shares the capture owner's journal and filesystem lock without borrowing its mutable source
interface. `DeliveryWorker` advances bounded pages independently of source work. Recovery commit precedes analytical
destination validation, so an analytical outage can accumulate remotely while collection continues. Exact committed
capabilities authorize local eviction; a durable deletion intent survives an interruption. Original inputs still owed
diagnostic analysis and the current working-set state have independent recovery obligations. An incident's originals
stay in the outbox until the analysis of its last revision has read them, also when the archive has them already. If
the queue needs their room, the originals of open incidents leave earlier. Completed delivery
metadata is compacted only after publication and local eviction. Failed, incomplete and quarantined captures retain their local quota and cannot be deleted by
this path. Exact remote native-range receipts prevent eviction from causing historical SQL recollection.

Service [recovery](../crates/culprit-native-collector/src/collector_service/restore.rs) checks the recovery
namespace of every surviving outbox, archive journal and delivery journal before creating missing state.
It checks saved outbox limits before replaying unfinished captures. Recovery acquires the writer fence,
restores the verified diagnostic working set and sealed native inputs still owed analysis, and starts a
diagnostic-only allocation epoch at the recovered sequence high-water mark. What a full outbox has no room for
is restored while delivery runs, because only delivery can make that room. Native work waits until all of it is back.

[Source activation](../crates/culprit-native-collector/src/collector_service/sources.rs) binds database credentials
only after recovery permits native work. Only a live enrollment with work can promote that same epoch to
native allocation. The storage fence cannot establish that earlier database work stopped. Unsettled native
work ends a bounded run. A long-running service [holds](../crates/culprit-native-collector/src/collector/fleet/holds.rs)
the server or pool where that work may still run and reads the others. [Delivery](../crates/culprit-native-collector/src/collector_service/destination.rs)
and offline analysis continue, and in delivery-only mode they need no database credentials.
Total volume loss requires an independent source-quiescence check before collection resumes. Recovered labels
authorize no native route. Recovery can hydrate an exact focused-result parent after local loss. Corrupt local
evidence fails admission.

Paged snapshot sources declare their dataset, source names and native observation start before streaming. Their
`finish` operation supplies final counts, observation end and source coverage after native identity checks. It cannot
change the database namespace, dataset, declared sources or start time. Sealed pages remain unpublished until this
completion matches the actual per-source rows and request budget. Missing closure, count mismatches and cancellation
keep the observation incomplete. Snapshot row and page admission precedes the next native page request; byte and row
checks also reject oversized responses. This protocol avoids requiring whole-source counts or materialization before
paging; each native reader still owns pagination consistency and any limits on proving absence.

Point snapshots carry typed operational facts and per-source coverage. Native operational readers own space units,
sequence precision, scope and source availability; the application projects localized names afterward. Exported
facts contain no rendered space labels. Source-level row counts participate in reference closure, so matching total
rows cannot hide misattributed source coverage. Complete empty sources can establish current absence within their
declared scope; unavailable or restricted sources preserve earlier evidence. Azure primary selection is an export
policy over native updateability facts; the shared activity reader still exposes those facts to interactive consumers.

[SQL Server wait collection](../crates/engines/mssql/knowledge/src/activity.rs) owns native cumulative wait reads and scan projections. The SQL Server native facet classifies
native wait types for scans, live sessions, retained snapshots and warehouse incidents. A scan's category mix and
pressure totals use one native snapshot. Export preserves nonzero idle and unknown types, exact integer
counts/times, native scope and unknown reset evidence. Short samples subtract integers before converting for display
and reject visible resets. Maximum wait duration is a maximum, not an additive counter or a derived interval cost.

[The file I/O reader](../crates/engines/mssql/knowledge/src/resources/reads/storage_io.rs) owns bounded file I/O facts and their application projection. Native function arguments
select only the target database and optional shared tempdb, never an all-database enumeration followed by a filter.
Left catalog joins preserve file IDs and counters when names/types are unavailable. Point exports retain exact totals,
zero-I/O files, units, unknown reset evidence and per-source closure; display ranking cannot truncate raw completeness.
`FileIoContext` carries independent read/write accounting and native replica context through raw capture, analysis,
findings and UI references. Hyperscale's special cache source is called only inside a positively qualified native
control-flow branch. Cache pages, page-server responses, simulated writes, log-service writes and replica accounting
cannot acquire conventional storage-operation semantics from an engine name or a nonzero timer. Unknown metadata
stays unknown. Log merging and storage grouping preserve accounting, replica, scope, reset and write operation.

[The tempdb reader](../crates/engines/mssql/knowledge/src/activity/reads/held/tempdb.rs) owns task allocation/deallocation reading and reuses the page reader's extracted
request participant checker. Scans and the selected task-space read adapt the same capture; `FrozenSource` owns paging,
completion and close proof. Capture-local task tuples provide no task generation or allocator evidence. Current
SQL is checked request context only. The pure `views::task_space` explanation is reused by report preparation and
the authenticated collected-evidence API; both stores keep the existing OperationalSamples schema and proof path.
Its typed explanation distinguishes native user-object, internal-object and mixed activity, including recorded
deallocations. Missing counters cannot establish a zero class or exclusive use; no subtraction constructs a
footprint. The scan, archive, UI, CLI and MCP consume that same explanation.

The existing page-target reader also retains parallel native task waits without rewriting their coordinator. Task
addresses and execution-context IDs distinguish capture-local rows, not persistent generations or latch owners. Exact
request/statement and task/wait rechecks qualify enrichment; ended tasks retain original evidence without acquiring
later SQL. Task visibility is admitted separately from database request visibility, and denied task access preserves
coordinator facts with partial coverage. When a follow-up asks for nothing but the tasks, denied task access is a
refusal that names the missing right. The follow-up reads run under the built-in safety policy. Durable activity-focused
lookups name only their original coordinator and reject task substitutes.

[The performance reader](../crates/engines/mssql/knowledge/src/resources/reads/performance.rs) reads shared native counter facts once for pressure and connection churn. Typed units and
counter nature come from the native counter format, not its display name. Unknown formats keep raw values and have
no derived meaning. Global projections never combine instance rows, missing counters never become zeroes and short
samples subtract integers before conversion. Empty native results are unavailable counters, not a clean measurement.

[Replication Knowledge](../crates/engines/mssql/knowledge/src/replication/reads.rs) owns bounded availability-replica and geo-link reads. Native identities, nullable roles,
state/mode codes, queues and primary-only geo lag are typed facts shared by app projection and telemetry. Catalog
metadata chooses optional columns; a failed statement never triggers a schema retry. Source coverage distinguishes
unavailable reads, unknown direction and successful emptiness, including when independently read parts disagree.

[Settings Knowledge](../crates/engines/mssql/knowledge/src/catalog/reads/settings.rs) owns database, scoped and server configuration decoding and projects the same typed observations into app settings and current telemetry. Query Store options reuse its existing native source and the app probe's result. Configured and active values, secondary values, NULLs, scope and native/default-spec provenance stay separate. Configuration, state, measurements and unclassified future options are distinct; only comparable configuration facts can establish a configuration change. Per-source failures remain visible even when other settings succeed. Known fresh-install server defaults belong to the owner; replica scope comes from the already-read native replication facts.

[The queue reader](../crates/engines/mssql/knowledge/src/operations/reads/queues.rs) owns current memory-grant and worker-task gauges. Counts use native request-level database
attribution; a session's default database cannot establish it. Unattributed members of shared queues remain coverage
metadata and cannot become this database's queue or a healthy zero. Worker-task joins retain native request IDs to
avoid multiplying MARS rows. App and export share units, selection thresholds, strict decoding and bounded ownership.

[The memory reader](../crates/engines/mssql/knowledge/src/activity/reads/held/memory.rs) extends that same activity reader with explicit current execution grants. Scans
and the current-memory telemetry profile reuse its context, row decoding, generations and SQL enrichment guards.
`ExecutionGrantObservation` separates waiting from granted reservations and preserves native optional/null columns.
A request with unresolved generation or database ownership cannot acquire a database scope. Current SQL remains
context rather than proof of the granting statement; native Resource Governor identifiers never imply an Azure
elastic-pool owner. Default scans skip this reader. Provisional results require final identity checks and confirmed
shutdown, and a shared snapshot keeps client labels and native counters.

[The memory failure reader](../crates/engines/mssql/knowledge/src/memory_failures/read.rs) is the single bounded native OOM decoder for scans and explicit shared-resource
collection. Only documented Azure SQL Database/Managed Instance products are admitted; boxed SQL Server and default
scan profiles never query the view. Both paths require final context verification and confirmed owned shutdown.
Native signed memory values and opaque bounded JSON are retained without forcing a guessed schema. Event time has
no established UTC offset, cause codes are heuristic classifications, and the buffer supplies neither complete
history nor a query/database owner. The pure view words this evidence independently from current pressure findings.
An event of an elastic pool belongs to the pool and the start of its process, never to the database that led to it.

[The processor reader](../crates/engines/mssql/knowledge/src/resources/reads/processors.rs) reads host logical processors, visible online user schedulers and their NUMA nodes through one bounded native operation. The app uses online SQL schedulers for its parallelism context. Export retains all three as separate exact server-scoped gauges; these measurements do not establish an Azure database's CPU quota or a cross-database resource identity. Unreadable topology stays unavailable, and zero visible schedulers does not become a usable zero-processor configuration.

[The plan cache summary](../crates/engines/mssql/knowledge/src/plan_cache/summary.rs) owns the database-filtered plan-cache aggregate. App and export share exact entry counts
and byte totals. Ad hoc and prepared entries with one cache lookup stay separate: parameterized reuse does not
increment this native counter, so prepared entries cannot establish wasted cache or execution frequency. The app's
cache advice uses only ad hoc entries. This operation scans cache metadata and has its own slow collection profile;
it is excluded from the fast operational profile and requires source-cost qualification before fleet scheduling.

[The index operation reader](../crates/engines/mssql/knowledge/src/catalog/reads/index_operations.rs) owns one database-scoped native relation, column detection and exact decoder.
The scan reads it once for heap forwarding and index contention; export retains the supported native counters
per object, index, partition and internal columnstore rowset. The application selects the counters it needs and
sums integers before display conversion. Hidden metadata and missing partition counters make the assessment
partial; they never become zero. A direct default generator is classified by the shared SQL lexer, with no
substring inference from literals or compound expressions. The metadata-cache reset epoch remains unknown.
`culprit-read::SnapshotSource` owns the snapshot lifecycle shared by SQL Server and PostgreSQL: declared source
membership, one native stream, cursor ownership, final EOF, coverage, identity verification and shutdown.
`FrozenSource` pages a bounded activity frame for both providers. Native adapters own admission, SQL, layout, decoding
and protocol completion; cancellation retires the lifecycle before another read can start. Neither shared source
knows a database engine or analytical destination.

[Query Store tuning](../crates/engines/mssql/knowledge/src/query_store/reads/tuning.rs) owns automatic options, recommendations, forced-plan counters and query hints.
Scans and `--collection tuning` share native layout detection and strict decoding. Each source has independent
coverage; hidden metadata and failed reads cannot become unsupported features or empty success. Recommendation-time
CPU statistics and exact aborted/execution counts are distinct from current runtime statistics. Native local dates
are retained separately from the app's UTC estimate. Configured forcing and hints remain collectible when Query
Store is OFF; the app uses them only with a readable workload. Hint IDs and replica scopes remain distinct, and
replica-specific fixes target the observed group. SQL is redacted at the export boundary, while native application
display retains it. Native query/plan IDs in this profile are observation-scoped references, with no resolved
definition or continuity claim. Per-replica plan-forcing locations require their separate native source. Without
them, `is_forced_plan` still proves that a plan is forced for no replica group. If it's set in a partitioned history,
nobody knows for which group, so the forcing stays unknown.

[The version store reader](../crates/engines/mssql/knowledge/src/operations/reads/version_store.rs) reads database-attributable tempdb version-store space from aggregated metadata,
preserving exact native kibibytes. Only a successful, fully known empty aggregate becomes zero. Native failures enter
coverage; the app converts a known gauge to bytes. Tempdb allocation stays separate from ADR's persistent store.
`version_store::persistent` owns the latter's metadata probe, ADR state and bounded native statistics. Disabled ADR
and known unsupported versions are not applicable; hidden metadata, failures and missing enabled-store data stay
unavailable. Exact off-row/online-index kibibytes, aborted counts, native transaction watermarks and cleaner times
remain typed facts. Native column availability distinguishes omitted fields from NULL. Cleaner datetimes retain
fractions without inventing a UTC offset. The app reports off-row PVS size as information, with no universal alarm
threshold; the same reader supplies its raw export. Tempdb bytes cannot supply cleanup-size context while ADR is
enabled or its state is unknown.

[The open transaction reader](../crates/engines/mssql/knowledge/src/operations/reads/open_transactions.rs) owns the current transaction horizon for the app and operational export. One bounded metadata read selects the oldest transaction with logged work or an explicit snapshot in this database, plus the oldest candidate whose instance-wide row-version membership cannot be attributed here. Unattributed candidates remain raw evidence and make source coverage partial; they never become a healthy zero or an attributed cleanup warning. Native session/transaction generations retain local datetime ticks, exact counters and LSNs; transaction age and time since XSN assignment remain separate. Clock anomalies leave age unknown. The export retains other Culprit sessions for overhead investigation; the app selects application sessions. This is a current statistic, not a transaction-event history, and disappearing from its selected maximum does not establish transaction completion. Version-store bytes describe the database; logged work alone does not establish log growth under ADR.

[Workspace](../crates/culprit-workspace/src/registry.rs) binds a provider's observations through
`culprit_workspace::ProviderReads`. Workload sources include Query Store and the plan cache on SQL Server,
`pg_stat_statements` on PostgreSQL, and `performance_schema` digests or the slow log on MySQL and
MariaDB. Catalog, index and table usage, waits, settings and pressure counters vary by engine.

Knowledge declares the engine's reads. Its `DECLARED_READS` holds the scan's sources and what the login needs for each
capture recipe. The [Workspace registry](../crates/culprit-workspace/src/registry.rs) takes it for every engine that it
installs, so an engine that hasn't decided on its rights doesn't compile. `culprit sources` prints the installed
sources. Each [`Source`](../crates/culprit-model/src/coverage.rs) has a stable name, a catalog description and the
capabilities it delivers. `Coverage::read` records a source failure as a note and explains which capabilities are
unavailable. A failed detail read limits the claims a check can make.

A new read of SQL Server is its own file with a `mod` line, and one row in [the table of
reads](../crates/engines/mssql/knowledge/src/reads.rs). The file has the row type, the statements, their decoder and one
recording of what a server answered. `saves` is a part of what only this read makes of the recording. The file also says
what the read costs, how often it repeats, which rights it needs and what happens without them, what it masks and who
may see it. None of this has a default, so a read that leaves one out doesn't compile. The dataset, the fact, the app's
types, the recipe and the host's binding follow from the table. [The trial](../dev/captured_read_trial/read.rs) has a
complete example.

The other engines are moving to the same form. What a read and its rows say about themselves on every engine is in
[Protocol](../crates/culprit-protocol/src/declared_reads.rs): the ID, how often it repeats, whether a collector may send it,
whether a standby answers it, and for each row the key, the scope, the masked texts and who may see it. What only one
engine has stands beside it, in a type of that engine. [SQLite's table](../crates/engines/sqlite/knowledge/src/reads.rs)
is built like this. Its reads have an example file instead of a recording, and
[the Provider Roster](../crates/culprit-provider-roster/src/bindings/sqlite/played.rs) reads each of them.
[YugabyteDB's table](../crates/engines/yugabyte/knowledge/src/reads.rs) is too. A list is one statement and its decoder,
and [the Provider Roster](../crates/culprit-provider-roster/src/bindings/yugabyte/played.rs) plays each recording on a
node of every release.

[The table of MySQL and MariaDB](../crates/engines/mysql/knowledge/src/reads.rs) is too. A read whose rows come from one
server at one moment is a `point` read: its file, a `mod` line and its row are all that it needs
([an example](../dev/captured_read_trial/mysql/read.rs)). The table's own text names the other forms. Each of those has a
capture of its own. [The Provider Roster](../crates/culprit-provider-roster/src/bindings/mysql/played.rs) plays every
recording through the real driver, against a server that answers only what the recording says.

[PostgreSQL's table](../crates/engines/postgres/knowledge/src/reads.rs) has four groups. A list that only PostgreSQL has is a
`ListRead`: one statement, its decoder and the row type. Its dataset, its fact and its source follow from the row in the table,
as [the trial](../dev/captured_read_trial/postgres/read.rs) shows. A page that every engine has says in its own file how the
pager gets it. A question is about one incident. The others follow one session or bring several sources at once. What
PostgreSQL and YugabyteDB say in the same words is in [their family's
crate](../crates/engines/postgres-family/knowledge/src/declared.rs). `recorded` answers each statement by its text, so the
recordings also prove on every release that a read sends exactly the statements that its row declares.

[ClickHouse's table](../crates/engines/clickhouse/knowledge/src/reads.rs) is another one. There one recipe sends many reads
in one capture. So each read also says which captures ask for it, and whether it comes with the others or explains what
they have found. The version, the limits and the rights of the recipe follow from its reads. A read without an approval is
declared and tested, and no capture sends it. Its row also names the IDs that clients chose for their requests
(`REQUEST_IDS`), because a client can choose one that no report can show.
[Its tests](../crates/engines/clickhouse/knowledge/src/reads/tests/examples.rs)
play the example rows of each read, and [a live test](../crates/engines/clickhouse/provider/src/native_tests.rs) asks a real
server for all of them.

What follows from the table is written by commands, never by hand. After the edits for a new read of any engine, run
`python3 -B dev/generated_bindings.py --write` for the app's types. If a scan asks the read, `culprit sources` has a new line
too. Look at it, and accept it with `CULPRIT_PIN_RECORD=1 cargo test --locked -p culprit-cli --test all said::`.

A finding can need a read of its own. Then the file of the read holds its check too, and the row implements
[`CheckedRow`](../crates/culprit-protocol/src/declared_reads/checked.rs): which source it is from, and which subject the
finding names. In `READ_BY` the read says that a scan takes the row itself, with `CheckedRows::of`. A live scan then asks
this read, and a saved capture brings the same rows, so the check sees no difference. All such reads of a scan share a
short time. The coverage names each read that was stopped, and the rest of the scan stays. The source of the read is among
those of the engine without another line. Every engine has this. MySQL saves these rows for a whole server, so there the
declaration of the check says in `judges` that it judges one. The trials add such a finding to
[SQL Server](../dev/finding_trial/trial.toml), to [SQLite](../dev/finding_trial/sqlite/trial.toml), to
[ClickHouse](../dev/finding_trial/clickhouse/trial.toml), to [MySQL](../dev/finding_trial/mysql/trial.toml), to
[PostgreSQL](../dev/finding_trial/postgres/trial.toml) and to [YugabyteDB](../dev/finding_trial/yugabyte/trial.toml) with
six edits, all in the packages of the engine. [A test of Workspace](../crates/culprit-workspace/tests/checked_reads.rs)
requires the same findings of a live scan and of a saved capture, for every such read in the tables. The
[new engine trial](#extension-proof) runs it for every pull request with the findings that the trials add.

A read can also fill a dataset that `every_engine` has, such as the tables. Its row names the dataset instead of adding
one. A dataset with a row in the table belongs to that read alone, and a recipe of another read for it doesn't compile.

A read has one of three forms. `point` gets all rows at once, `paged` gets them in pages, and `selected` asks about one
object that the request names. Reads that fit none of them are `own`: they declare the same and keep their own capture.
[The Provider Roster](../crates/culprit-provider-roster/src/bindings/mssql/telemetry_routes/recorded.rs) plays every
recording on each product that the read admits. A recording can also belong to one version of SQL Server. The play fails
if nothing that comes out has the part in `saves`, or if another read of the table gives the same. It also fails if a
row holds a text that isn't declared, if a declared place stays empty, or if a login without one of the rights doesn't
get a gap that names it. If only a part of the answer needs a right, such as the name of a procedure, the read declares
that part under `parts`. Then the play also fails if anything else is missing without the right, or if the answer
doesn't name it.

The live jobs start SQL Server 2017, 2019, 2022 and 2025. Each of them gets every statement that the recordings send to a
server of its release, and the whole read wherever no incident is needed to ask it. So
[the live test](../crates/culprit-provider-roster/src/bindings/mssql/native_captures/every_read.rs) covers a new read
without another line. If a server can't answer a statement, the test names the reason in a list of its own, and an entry
that is no longer needed fails. No live job has what only Azure answers, so SQL Server 2025 also reads the text of every
declared statement without running it. A mistake in one fails, and so does a name that this server doesn't know, unless the
test lists it as one that only Azure has. The server can't check a text that fills a temp table in this way, so the test runs
such a text. Each of these servers also runs the commands that a finding about a plan or a hint
gives,
[exactly as they're written](../crates/engines/mssql/provider/src/query_store/native_tests/plan_commands.rs).

An elastic pool refuses more than a database of its own, and so do Basic, S0 and S1.
[One list](../crates/engines/mssql/knowledge/src/test_support/elastic_pool.rs) says which views Microsoft's pages open there
only to a role on the server. The play refuses them by this list, whatever the read declares. So it fails if a read loses
rows and doesn't declare the role, or declares another one. It also fails for a view that nobody has decided about yet: the
section "Permissions" of its page says who sees it.

The engine's `questions.rs` says what makes the collector open a read that isn't on its schedule. For each kind of case
it names the reads that show it first and lists those that it asks for, or says that the first report is the whole
story, that another case asks, or why nobody asks. Some kinds exist on every engine, such as a lock wait. The others
belong to one engine and say this in [their declaration](#adding-an-incident). A read for an investigation that no case
asks for stands in a list of its own with the reason. [The rule](../crates/culprit-protocol/src/recipes/asked.rs)
compares this with the registered recipes, and a test of the Workspace registry fails if a read is never asked for, or
is asked for without an approval of its cost. The planner asks nothing that isn't declared for the trigger, so the list
can't fall behind the collector.

Source names are stored in snapshots and archive references. Core's
[catalog of names](../crates/culprit-core/src/coverage.rs) is the union of what the engines declare in their `SCAN_SOURCES`,
sorted by name, so a new source is added in its engine only. In a shared report, a name that isn't in the catalog is hidden.
New logical names use lowercase words joined by hyphens. Qualified native identifiers keep their engine spelling,
as in `system.query_log`. [Coverage](../crates/culprit-model/src/coverage.rs) compares spaces and underscores alike and
ignores ASCII case. A hyphen remains distinct. [SourceId](../crates/culprit-model/src/ids.rs) also accepts custom provider
names. A list that names a source twice [doesn't compile](../crates/culprit-protocol/src/scan_sources.rs), and the
[source check](../dev/check-source-catalog.py) finds a declared source that its engine's list leaves out.

Each read also records a typed `SourceOutcome` in `Snapshot.sources`: `Collected`, `Empty`, `Partial`,
`Unavailable`, or `NotApplicable`, with a reason where needed. `Coverage::read_rows` distinguishes a successful empty
catalog from a failed read. Composite readers call `completed` after decoding, `partial` when some evidence could not
be read, and `not_applicable` only after establishing that a source does not apply. Concurrent parts merge
conservatively: one successful part cannot erase a failure. Collectors hand their coverage to the snapshot with
`Coverage::apply_to`. Informational `note`s do not change
outcomes, and are never read as one. A source a scan didn't record has neither a problem nor a clean result: the checks
that need it stay unassessed, and what they found still stands. An engine lists its sources in
`EvidencePolicy::declared`, so a shared rule doesn't wait for a source of another engine. A scan that skips a read
records `Unavailable` with the reason, or `NotApplicable` when there is nothing to read.

One missing right can keep a login from many sources. So `Source::needs` declares the right of each source, with its name
on each platform, and `Coverage::on_platforms` says which server it is. A refusal then goes into
[`Snapshot.closed`](../crates/culprit-model/src/coverage/closed.rs), one entry for each right with everything that can't be
read in full without it, and not into a note for each source. The app, the CLI, the Markdown report and the tools for agents
show that sentence. An error counts as such a refusal by its type (`Error::is_about_a_right`), never by its text.

Some servers raise no error and leave out what the login may not see, so an empty list looks like a database without
tables. For such a read, `DeclaredRight::every_row` declares the right that shows it everything. The engine asks its
server once for each connection what the login may see and answers `Held` for a right. `HiddenRows::of` decides from both
what the scan and the saved read say: nothing, which right is missing, or that nobody knows it. In the last two cases the
source is partial.

Each source either delivers a `Capability` or doesn't. A provider keeps that account in a `culprit_model::Coverage`,
starting from what its probe found: `delivered`, `lacking` (with the reason and the fix), `lost` (the probe expected it,
the source couldn't read it, with the source's own reason), `withdraw` (expected, but it held nothing), `failed` (a
read error: a note, and the capability locked with why) and `note`. Failed reads lock the checks that need them and preserve the reason. A scan still needs a
successful probe and confirmed native shutdown.

Rules every source follows:

- **Safe on production.** Statistics and catalog views only, short timeouts, and every statement tagged `/* culprit */`
  so the workload never counts Culprit's own reads.
- **One database.** A snapshot describes the database it scanned. A server-, instance- or pool-wide view is filtered to
  that database where it's read (`DB_ID()`, `current_database()`), or marked shared and not graded. Another database's
  statements, deadlocks or transactions are never this one's.
- **Unknown is not zero.** A number the engine doesn't keep is `None`, never 0: zero reads of an index, zero rows of an
  `UPDATE` and zero waits are claims.
- **Say what a number covers.** A window says how many hours it really holds; cumulative counters say since when (a
  restart, a statistics reset), and a drop in a running total is a reset only when the source's own marker moved.
  PostgreSQL's counters outlive a clean restart and are discarded by a crash recovery that keeps the start time, so
  their age is the one the scan measured (`stats_reset`, else when statistics were last discarded), never the time
  since the server started.
- **Planning never lends this login's privileges.** PostgreSQL's planner runs the functions and operators a statement
  reaches (constants folded, a column's common values compared), with the privileges of whoever plans it, and neither
  `search_path` nor `SET ROLE` keeps someone else's code out. [PostgreSQL planning](../crates/engines/postgres/provider/src/trust.rs) uses a
  read-only transaction that is rolled back. A login that can do more than read statistics plans only its own copy of
  a statement (during a scan, and on demand through `Provider::explain_recorded`), and nothing while functions or
  operators other roles wrote are in reach. Culprit's own statements in a scan resolve names in the catalog only
  (`search_path = pg_catalog, pg_temp`), and the server doesn't compile them (`jit = off`). A plan uses what the
  database has for both.
- **The plan that runs now.** A plan describes the database when it was captured. Query Store keeps a plan's first XML,
  so a plan older than its table is marked in the prepare stage.
- **Say what kind of source it is.** A provider sets `Workload::kind` (`WorkloadKind`: Query Store, the plan cache,
  pg_stat_statements, performance_schema, the slow log, an application's log) beside the source's name for sentences.
  The rules that depend on it (a slow log keeps only slow runs, performance_schema's histograms count from the start)
  ask `Workload::kind()`, never the name. The same for a product that rides on another's provider:
  use `ResolvedServer::product_descriptor` on the admitted server.
- **Date the counters.** Usage counters count from the latest moment they may have started: the server's start, a
  statistics reset, a database restored or reopened since, MariaDB's userstat turned on. The read of the counters dates
  them (`IndexStat::counters_since`): PostgreSQL by `stats_reset`, SQL Server by the oldest use still on record, which
  is no older than the counters and needs no right to see the server's start. What can't be dated proves nothing before
  the scan. The counters of a table and the totals of a server bring their own start the same way
  (`TableStat::counted_from`, `Signal::counted_from`), so no check borrows the server's uptime. A check that says "at
  least so many a day" divides by the longest time that they can have counted. One that says "nobody used it" takes the
  shortest time that is sure. The scans add what they saw
  (`culprit-core/src/analysis/history/indexes.rs::date_new_indexes`). When scans couldn't list the indexes and no
  earlier list settles what came meanwhile, every index may be as new as the scan after. Absence waits a week from then.

### Provider collection boundaries

A source read has two owners. The engine's Knowledge code declares which data to request and how
to interpret it. The provider owns the native session and settles it before any evidence leaves.
A source failure records unavailable coverage and a reason. The scan still needs a successful
probe and confirmed settlement.

| Scan | How reads run |
|---|---|
| [PostgreSQL](../crates/engines/postgres/provider/src/collect.rs) | Up to **four groups at once**. Workload uses the primary session after the probe. Catalog, server state and optional memory allocations can each use a separate session. The [reads whose rows a check looks at as they are](../crates/engines/postgres/provider/src/checked.rs) come after the server state, one after the other and for 10 seconds at most, so they need no session more. All groups share [one deadline and query allowance](../crates/culprit-pgwire-host/src/read/application.rs). Each session finishes its own work. |
| [MySQL and MariaDB](../crates/engines/mysql/knowledge/src/reads/acquire/collect.rs) | The main workload and metadata reads run **in sequence on one reader**. Tables, columns, indexes, foreign keys, settings and waits therefore do not open parallel source connections. Optional reads follow their own eligibility rules. The last ones are [the reads whose rows a check looks at](../crates/engines/mysql/knowledge/src/reads/acquire/checked.rs), one after the other and within 10 seconds in all. |

[PostgreSQL Knowledge](../crates/engines/postgres/knowledge/src/reads) defines the statement
layout, catalog reads, settings, replication, sequence capacity, cleanup horizons and activity
facts. Scans, Live and background collection use these declarations. Telemetry preserves native
identities, integer strings, fractional measurements, units, scope and reset evidence. Counter
polling omits query text. Definition collection has a separate cadence.

Catalog export avoids expression deparsing and physical relation-size functions. Unavailable
definitions remain explicit. The [read session](../crates/culprit-pgwire-host/src/read.rs) owns
its native client, driver and SSH route through completion or cancellation. A CancelRequest asks
the server to stop. Only the original response proves completion: with the server's error, or
with ReadyForQuery after its rows. After an error the session has two seconds of its own to get
ready for the next statement. Nothing runs in that time, so nobody asks for a stop, and a session
that isn't ready by then is closed. An interrupted client is discarded. Unconfirmed shutdown
blocks further work on that connector.

The cleanup reader retains native session, transaction, prepared-transaction and slot lifetimes separately.
`RetentionObservation` names each native horizon and the cleanup classes it protects; current-database data,
current-database catalogs and shared catalogs have distinct qualification. `RetentionCoverage` accompanies even
an empty collector capture, so warehouse reads do not have to infer completeness from the presence of holders.
Database-filtered observations cannot qualify a global shared-catalog boundary, and recovery has additional
unobserved horizons. Pure checks preserve ties and partial observations, without treating previous SQL as the
transaction's origin or generating a PID-only termination command. The native facet's cleanup policy declares the
native retention semantics; shared SQL grammar does not grant another engine PostgreSQL cleanup behavior.

PostgreSQL's [plan decoder](../crates/engines/postgres/portable/src/plan/decoder.rs) uses the
[family JSON reader](../crates/engines/postgres-family/portable/src/plan/json.rs). Generic-plan
and normalized-statement annotations travel with each parsed plan regardless of its capture path.

YugabyteDB has its own probe, catalogs, workload, native DIST plan reader and live sources. The shared `culprit-pgwire`
transport and `culprit-pgwire-host` adapter supply authenticated/TLS sessions, planning ownership checks and bounded SQL execution.
YSQL shares the PostgreSQL family's grammar without inheriting heap, buffer-cache or vacuum measurements.
YugabyteDB's profile separately declares planning terminology and settings, write-row counts, per-statement
lock timing, log terminology and missing measurements. The UI consumes these generated facts rather than identifying
an engine by name. `wait_sampling` describes session sampling versus counter deltas. Each engine must declare both;
cross-engine tests cover the declarations and query-cost rendering. Shared statement statistics do not imply shared
WAL, heap or server-wide measurement semantics.
`constraint_validation` separately identifies optimizer trust, CHECK exclusion and deferred validation. The UI and
constraint checks consume that fact. Shared grammar never establishes how an engine accumulates worker timing.
Database product identity is separate from the execution provider: MariaDB uses the MySQL provider and TimescaleDB
uses PostgreSQL. Each engine's portable profile (`crates/engines/<engine>/portable/src/profile.rs`) declares its products, stable `DatabaseProduct` identifiers, labels and recognition
rules through portable product descriptors. `ServerInfo` resolves those facts without allocating; generated `EngineFacts`
exports the same metadata, including accepted plan formats, to the UI. Product logos use the generated identifiers and do not infer execution capabilities.
`crates/culprit-workspace/tests/plans/samples.json` maps each product to native comparison captures. The `share_sample` example (`crates/culprit-workspace/examples/share_sample.rs`) parses that
catalog to generate lazy-loaded desktop samples and browser comparisons. Tests compare coverage against all declared
products, verify the native parser and compare bundled output with fresh parsing; adding a product requires its plan
format and captured sample. The Plans view contains no separate product list.
Runtime-spread wording also follows these facts and the captured workload source; a missing histogram does not prove
that a product or version lacks histogram support. Server names use `ServerInfo::name`. Index hiding and removal
advice resolve in the engine specification using the product, version and managed-table kind; unknown versions do
not establish support for hiding an index. Checks consume that decision instead of repeating MySQL/MariaDB gates.
Native index hash groups remain separate from ordered keys. Distributed workload comparisons bind the contributing
node set and each node's reset epoch through `CounterSet`; partial contributors or unknown epochs cannot establish a
continuous counter history. Local index zeros cannot establish cluster-wide absence.

`RuntimeDistribution` represents one observed population. Its typed quantiles distinguish retained sample values
from native histogram bounds; native picosecond timers and counts keep exact integer strings. Later histograms do
not borrow a statement summary's count, reset, mean or extrema. Checks compare bounds within one qualified
population, while the UI presents independent observations separately. A bad or unavailable distribution does not
erase valid statement statistics or another usable observation.

`StatementRuntimeDistribution` adds a native identity, scope, source clock and reset qualification to exactly one
such population. Both stores retain it as an existing operational fact; the authenticated collected-resource
analyzer calls the same pure explanation as other consumers. Per-source coverage and warehouse read gaps remain
separate. These point facts supply neither query definitions, application ownership nor a causal runtime diagnosis.

Native query-variant metadata belongs to an identity-checked `QueryDefinition`. Both warehouse adapters preserve
the same logical projection and original row proof; the archived analyzer carries the metadata into its scoped
query group without manufacturing dispatcher runtime. A plan-average difference remains an informational candidate
and cannot absorb an independent heavy-query finding or replace an engine's own tuning recommendation.

Native QPM history has a separate `QueryStat::plan_history` context. Cache entry counts and dates are independent of
the statement-statistics period; `workload_plans()` exposes only variants that share that period to causal checks,
charts and runtime weighting. A captured cache body stays separate from the current estimate, and opens from the saved
report before provider or credential resolution. Missing native estimates
remain unknown in the shared plan projection, and redacted constants cannot establish filter selectivity.

Native ASH lives in the snapshot's `activity_history`, separate from measured `WaitStat` durations and statement
statistics. Its bounded event groups preserve component, query identity and sampling weight in their own period.
The waits view derives sample shares, keeps elapsed time unknown and adds no resource-pressure verdict. Local reads
bound the native function by time; configured global views receive constant filters. UI event groups are paginated,
and wait-tool summaries borrow operational evidence without serializing the raw history a second time.

The snapshot's `termination_history` independently retains native unexpected-termination records. Collectors
project recognized reason codes, query IDs, timestamps and observation nodes, without transferring raw SQL or
free-form messages. Their visibility, retention and dates stay separate from successful statement statistics;
the dashboard does not divide them by workload calls or infer an ongoing incident. CLI output retains the bounded
records, the UI pages them, and MCP bounds its event summary without serializing the history twice.

The snapshot's `node_resources` stores shared native node observations without turning host CPU, VM memory or
TServer allocations into database-specific `Pressure` signals. The reader projects known scalar fields only,
validates finite values, distinguishes unlimited limits from missing data, and checks node inventory across the
read. UI, CLI and MCP retain the source's observation interval and process scope; UI pages nodes and MCP bounds its
node summary without serializing the inventory twice. These observations remain informational, independent of
workload rates and retained activity samples.

### Platforms: where a database runs

Engine Knowledge identifies the managed service from the probe. The snapshot records the typed
`culprit_model::Platform` on `ServerInfo`. Its cloud label is for display. Model owns the shared platform labels,
monitoring providers and native setting controls. Each engine owns the consequences for its reads and advice.
For example, PostgreSQL Knowledge chooses how to enable statement statistics and when storage-managed WAL
rules out checkpoint pressure. These decisions and the setting-control messages stay outside the browser package.

### Engine identity and policy

Use `Roster::resolve(&id)` at an operation boundary. Pass the resulting handle to code that needs
the engine's grammar, limits, advice or source interpretations. Plan operations read policy from
the plan's admitted owner. Workload counters and catalog context stay with their snapshot's owner.

Each portable owner declares a complete profile and codec registration. The roster generates UI
wire identities and composes the owner codecs. Native interpretation comes from the owner's
knowledge. The native composition binds that knowledge to the matching owner.

## 2. The snapshot

`culprit_model::SnapshotBase` carries the portable workload, plans, catalog, settings, counters and source
coverage. Concrete native inputs are bound to that base and supply typed contributions. A generic check
reads the admitted scan and the evidence it asks for.

The [snapshot constructor](../crates/culprit-core/src/model/snapshot_pair.rs) pairs one base with
the native facts from its source. The [ownership traversal](../crates/culprit-model/src/engine_owners.rs)
checks the source on live input, borrowed drafts and reopened data. Every nested native claim must
match that engine, even when the roster knows both engines. For example, a SQL Server plan cache
cannot be used as evidence in a PostgreSQL snapshot.

[Draft accessors](../crates/culprit-core/src/facts/singleton.rs) check a native read's owner,
envelope and uniqueness before lending it. A typed replacement or clear for the wrong engine
returns an error and leaves the original intact. A historical read selected for a scan keeps its
own time bounds and database identity. It still needs the engine admitted for that scan. A
server-wide reading also retains its native measurement scope.

An attached plan can come from a different parser. Its portable tree, wire record and native
attachment each establish a separate owner scope. The traversal checks the plan's children under
that owner and restores the snapshot's scope before visiting the next field. Both owners must be
installed. The boundary check restricts independent scopes to these plan types.

Types shown by the UI derive `ts_rs::TS`. That name belongs to [`culprit-typescript`](../crates/culprit-typescript). It
leaves the derive and everything marked `#[ts_rs::writer]` out of ordinary builds, because their code is nearly half of
what the compiler reads of the model. Only the command below builds with the real `ts-rs`.
From the repository root, run `python3 -B dev/generated_bindings.py --write` to regenerate
`app/src/gen`. Each Rust writer exports to an empty staging directory. The assembler selects the
canonical owner for each declaration and JSON catalog. Run the same command with `--check`
to check the whole directory and its bytes without changing the checkout. Linux CI runs that check.

When adding or removing a public binding, update its Rust writer and the owner's file inventory
in `dev/generated_bindings.py` or `dev/generated-bindings-core.txt`. Regeneration publishes the
declared set, so a removed binding disappears from `app/src/gen` with its inventory entry.
Review the generated diff before committing it.

The [saved-report service](../crates/culprit-workspace/src/reporting.rs) verifies a scan's input,
resolves the snapshot and plan owners, then runs the current analysis. A saved plan retains its
captured facts. Where prior local scans are available, `reports::rebase_on_scans_in` uses their
retained counters to rebuild the timeline before analysis.

[Timeline events](../crates/culprit-model/src/events/table.rs) store the original schema and
table name as separate fields. A table named `b.c` in schema `a` and table `c` in schema `a.b`
therefore retain distinct event IDs. A qualified reference must match both parts. An unqualified
reference can name a candidate for query context. It cannot date an index. The
[age calculation](../crates/culprit-checks/src/history/ages.rs) applies a table reset to that
table alone and a database reset to all affected tables. Adding a foreign key leaves the ages of
existing indexes unchanged. The [history tests](../crates/culprit-workspace/src/history/tests.rs)
cover these distinctions through a saved timeline.

### Retained evidence and provenance

`Report.snapshot` is the prepared view. `Report.evidence.input` retains the snapshot before pure preparation;
Workspace scans additionally retain the provider's original picture in `evidence.collected`, before history adds
baselines, dates counters or sets aside replica usage. Database-recorded change events remain separate. Replaying a
report starts from retained input and reruns today's preparation and checks. The original
collection is preserved, and a reread never rewrites the saved file. Replays do not nest reports or grow a version chain.
A published report without retained evidence uses its prepared picture with the explicit `PreparedReport` origin.
Replaying it preserves the identity of the previous analyzer. Raw snapshots enter through `Snapshot` instead.
A full report requires provenance and one assessment per query in the prepared workload. An empty workload
has an empty list of assessments. An unavailable workload has no assessment. Reanalysis reads the retained
input independently of the rendered summary.

`Report.provenance` records the analyzer and collector component versions, optional build revisions, actual pipeline
registration order, and extension versions supplied by their `version()` methods. Unknown extension or external-provider
versions remain unknown. Baseline references identify the actual historical scan ids, dates and
database identities used for workload trends, query activity, inferred windows, index ages, growth and counters. Only
workload comparisons carry workload measurement context; index and operational counters do not borrow that clock.
A baseline that names no scan keeps only its date, and never acquires today's endpoint or an id guessed from a rounded
timestamp. Index-age history uses only this database's past scans.

Saved reports use a versioned private JSON encoding: the prepared snapshot appears once, with lossless flat-path
differences for retained input and collection. Loading restores the full report. Immutable native plan text is shared
in memory across these snapshots. Report lists read small summary sidecars, without deserializing plans and retained
evidence. Culprit reads only what the current version writes: a snapshot records its format (`SNAPSHOT_FORMAT`), and one
in another format is refused, never half-read with missing fields filled in.
Snapshot, collector export, delivery preparation, Outbox/fleet journals and the diagnostic controller version their
own serialized contracts. Their constants live beside each owner's encoding; native representation and projection
normalization have separate versions. An export-header change does not change an unrelated journal schema. These
formats require fresh state, without aliases or migrations.

A physically complete capture can retain explicitly unresolved native query/plan references. Every supplied
definition ID must still resolve exactly, and native source rechecks, rosters and file integrity remain mandatory.
Transport membership uses the original batch and one-based stream ordinal; semantic `RecordId` stays absent when
unresolved. Published reference coverage is authenticated. Trusted revision views and totals exclude unresolved
coverage, while raw readback retains original facts. Compact informational positions preserve capture/manifest,
source digest, original stream counts and payload digest; they cannot become diagnostic references or dispatch
permission. Retained parameter proofs and private source-session work keep their existing boundaries.

Consumers request only what they need. `latest_snapshot` and scan-to-scan comparisons read the prepared snapshot
directly, skipping derived views and retained evidence. Analysis readers reconstruct retained input and collection
without decoding a typed prepared snapshot or obsolete derived views. They share the same origin/provenance
constructors as in-memory replay, validate retained differences, and never rewrite a saved artifact.

For a repeatable offline profile, `profile_reports` creates a synthetic workload from the checked-in SQL Server
fixture. Run each measured mode separately so preparation does not inflate its peak memory:

```sh
culprit_profile_dir=$(mktemp -d "${TMPDIR:-/tmp}/culprit-profile.XXXXXX")
cargo run --locked -p culprit-workspace --example profile_reports -- prepare "$culprit_profile_dir" 1000
target/debug/examples/profile_reports load "$culprit_profile_dir" 3
target/debug/examples/profile_reports snapshot "$culprit_profile_dir" 3
target/debug/examples/profile_reports replay "$culprit_profile_dir" 3
```

The modes print workload size and mean wall time as JSON. On macOS, prefix an individual measured command with
`/usr/bin/time -l` for peak resident memory. Compare the same file, build profile and iteration count; these local
debug measurements describe the code path and are not release latency guarantees.

Each Workspace owns a [blocking pool](../crates/culprit-workspace/src/operation.rs) with two workers.
All handles cloned from it share that queue, including desktop commands, MCP tools and asynchronous Workspace services. Report context, scan history/analysis/persistence, period comparisons, plan parsing, exports and
disk-backed commands use this pool. Queue acquisition has a deadline; cancelled queued calls start no work.
Database futures stay asynchronous; live period statistics, switch-plan reads and recorded changes share an observation
deadline after authentication. Plan context readers release retained evidence before awaiting the database;
period comparisons retain only dates, source and counters across network waits.
Editor linting checks the small latest pointer and releases its snapshot-cache
mutex before analysis. Brief generation reads its global fallback only when the selected window has no saved report.

The desktop, CLI JSON and generated browser demo keep provenance and omit `evidence` from their view.
MCP returns focused views. Reports and digests evaluate the admitted original evidence once per input.
Redaction projects that result for the reader. A projection cannot rerun checks, change severity or add
an unredacted collection or recorded event to a shared replay.

Sharing hides the values of the user's tables: literals and parameters in statements and plans, predicates, histogram
bounds, partition keys, lock keys and the text of an engine's errors. It shows every name, login, application, host,
session, path and setting, since a reader needs them to find what is at fault. Redaction version 2 uses the admitted
engine's grammar to scan statements. Unsupported or incomplete input must fail closed.

A read that holds none of these values stays in a shared copy as it was collected, with its receipt. If a captured read
holds one, `hide_for_sharing` hides that field, and the read's origin says `shared_copy`. A digest of text with literals
counts as one, since a guess can confirm it. A saved file can hold a read that is not valid, or a loose row that no scan
stores. Those stay out, and the coverage names the reads.

A saved row is masked before it gets its digest. It can still have the digest that a text had before that, which tells a
store that the original changed. The rows of a scan and of a live view still have their values, so a reference to one has
neither a digest of the row nor one of its capture.

SQL Server names a locked row by a hash of its key, and the lock of an application by a hash of the name that the
application chose. Neither hash has a secret, so somebody could try values until one fits. The name of
such a lock withholds itself (`NativeIdentity::withheld`). It is whole where the operator keeps the evidence, on purpose: an
incident is recognized by it from one poll to the next, and nothing else names the row. Shared reports, the archive, the
command line and MCP show the kind of the lock, the numbers of its database and object and the table's name, and
`withheld-1` in place of the hash. A second row in the same answer is `withheld-2`, so it stays visible which sessions wait
for the same row. A key or an ID that somebody is shown covers what every reader sees, so two questions about two rows of one
index can have one key. Their proofs differ. A qualifier of a native identity is plain text and never holds a hash of a value.

The digest of a stored row covers every value in it, so it would confirm a guess of such a hash too. So would the digest
of a capture, of a statement or a plan with its values, or of an index's own expression. The version of a definition
covers those, and the ID of its row covers the version. Each of them has the type `OriginalDigest`
([`original_digest.rs`](../crates/culprit-model/src/original_digest.rs)), which writes `withheld` in place of itself for a
reader without the originals. A reference with withheld digests still opens the row, by its batch and its place there: the
archive takes them from its own manifest and checks the row against them. A text names a row by that place, too. A digest
that covers only masked text, names or what Culprit itself wrote stays plain text, and `dev/check-boundaries.py` lists
each of those with its reason.

An ID names something, and a digest proves it. Only the second one covers what is hidden. An ID made from references, such as
`episode_id`, `revision_id`, `analysis_id` or the `key` of a reference, covers what every reader sees of them
(`capture_id`, from `Digest::id`). So it's the same whatever a row hides, and a reader has nothing to test a guess on: for a
capture with one view whose only hidden value is a tax number, everything else that a digest covers is public. Rows and
captures stay apart by the ID of their read and their place in it. An ID proves nothing. Whoever has to know that nothing was
exchanged compares the reference itself or its `proof`, which covers the digests and has the type `OriginalDigest`.
`dev/check-boundaries.py` refuses a digest in place of these IDs.

SQL Server names texts and plans by handles, and most of them hold a hash of the text with its values. All of them have the
type `Handle` ([`handle.rs`](../crates/engines/mssql/portable/src/handle.rs)). Every reader sees the handle of a procedure, a
function or a trigger, which has nothing of the text. In place of any other one, a reader without the originals gets
`withheld-1`, `withheld-2` and so on, and within one answer the same number is the same text. Such a reader still finds the
statement on the server by its `query_hash`, its plan hash or its ID in Query Store. A shared type keeps such a name in the
`original` of a `NativeIdentity` or in a `NativeValue`, and the engine's package decides which names go there. Two cached
statements that differ only in their handles get numbers, so that their keys differ and still say nothing about the text.

What is written for a reader never gets into a store. A surface opens the scope of a reader, and without one its writer
assumes a reader without the originals (`for_any_reader`). Whatever writes a file, a journal, a warehouse row or a digest does
it with `for_the_store`, which leaves that scope. `dev/check-boundaries.py` refuses a reader's scope in any other package.

No output shows a password. A client chooses the name that it reports, and some report their whole connection string.
[`ClientName`](../crates/culprit-model/src/client_name.rs) replaces the password when the name is read, so it never
reaches a snapshot, a finding's ID or the archive. Give this type to every field that holds what a client reports.

A shared finding keeps its title, summary, fix and steps. A check's words run once more under the
[recorder](../crates/culprit-model/src/i18n/recording.rs), so each text has a recipe: a catalog message and its typed
arguments. The [masker](../crates/culprit-checks/src/finding_names/text.rs) reads the recipe, never the finished
sentence. Fixed words and measurements stay. An argument stays when its role names something, as
[the list of roles](../crates/culprit-check-kit/src/recipes.rs) says. Any other argument becomes "…". A text without a
recipe, or with one that says something else, is withheld whole. So write a finding's text with catalog messages, pass
a measurement as a number, and add the role of a new kind of name to the list.

Some hidden values are what other rows point to: a partition's ID, the name of a part, the text of an index filter. In
one shared report the same value always has the same numbered label, such as `[partition]#1`. The numbers follow the
order of appearance. They start again in the next report, so a label never says that two reports mean the same value.
A comparison of two scans treats such a label as unknown, never as the same or as changed.

No shared output needs a key. [The workspace's key](../crates/culprit-workspace/src/redaction_ingress.rs) only makes the
fingerprint of an agent's statement in the audit log. Opening an existing workspace cannot create or replace it, and
such a statement is refused while the key is unavailable. A connection keeps its fingerprints when it is renamed. An
alias that points to another endpoint gets new ones.

Use `StorageIdentities` with the admitted snapshot to compare original file measurements. A portable
`FileReference` can establish a key by itself only after its path, database, replica and reset epoch have all
been projected. A path token alone cannot identify that population. Engine knowledge owns native sharing rules
and declares which coverage reasons may survive. The admitted portable plan profile owns XML and parameter
type handling for desktop and browser callers alike.

Capture typed facts before masking. For example, `IndexFilterFacts` keeps an opaque equivalence fingerprint and the
query ids whose original text established coverage. Different predicates can display the same placeholders without
being equivalent. Parameterized or unsupported predicates stay unproven. Plan hints and recorded messages also carry
the facts needed for replay. Consumers never need to infer these facts from rendered text.

`culprit_model::AdviceSql` stores registered product fragments and typed arguments. The admitted engine owns the
fragment registry, grammar and quoting rules. `SuggestedSql` distinguishes advice from user and engine statements.
A private report stores these typed values so a later consumer can still apply the right disclosure policy. At the
presentation boundary, render advice for that owner and access level, preserving product constants and masking
private arguments. Use the statement scanner for user and engine SQL. Refuse an unavailable owner or an invalid
fragment instead of rendering unchecked text.
Public deadlock collection limits come from the admitted owner when private collector notes are removed, so sharing still
explains the latest-only report or the counter without graphs.

## 3. The pipeline: from a snapshot to a report

The native [Pipeline](../crates/culprit-core/src/analysis/pipeline.rs) binds a snapshot to its roster and keeps its input for
provenance. It runs these steps in order.

1. Prepare the snapshot and re-admit it after each step that can change evidence.
2. Project operational sections from the prepared evidence.
3. Detect findings, assess check coverage and record locked checks with their reasons.
4. Refine findings across checks using typed evidence and retain the decisions.
5. Assign final actionability, rank findings, grade health findings and summarize the report.
6. Annotate admitted plans, record which checks produced findings and admit the operational projection
   before returning the report.

An embedder can extend `Pipeline::builtin()` with `with_check_in`, `with_prepare` and `with_refine`.
An extension cannot replace a built-in check ID.

### Refinement decisions

[Checks](../crates/culprit-checks/src/refine/mod.rs) lists the built-in policies in
`BUILTIN_POLICIES`, in the order they run. [Core](../crates/culprit-core/src/analysis/refine.rs)
binds them to the concrete report. Each policy selects a structured decision from the evidence
before applying state and composing its explanation. Detectors attach the
cross-finding facts they establish to `Finding::facts`: column lists, a recorded plan transition, lock waits and
write measurements. Human titles, metric labels and sentences do not identify those facts. Wording-only rules have
mutable access to display fields, never rank, actionability, query references or executable SQL.

Finding IDs are opaque references for links and traces. `FindingFacts::cause` identifies evidence used by a
refinement policy, and `workload_dependency` distinguishes current-statement evidence from contextual query links.
Table and cleanup-holder references survive changes to the displayed subject. Storage findings retain structured
file references, including database, scope and reset identity; display metrics never identify their files.

`Report::refinement` records the rule, affected finding and evidence references, with typed outcomes for history,
withheld fixes, absorption and coverage. Transferring only some queries records a partial transfer and recalculates
the source finding from its remaining evidence. Every removed detector finding must lead to a retained cause;
fixture invariants check this chain. Missing linked queries cannot prove a whole group stopped or redistribute its
measurements to the known subset. An external `Refine` implementation returns its decisions from
`refine_traced_in` with the admitted engine and check registry in scope.

### Checks

A [Check Kit declaration](../crates/culprit-check-kit/src/check.rs) names the stable check ID,
applicability, evidence requirements and presentation roles. Built-in checks register that declaration
directly. The declaration supplies a function that creates the localized title and description when
requested. Admission and replay use the ID without rendering any text. A diagnosis takes an admitted `Scan`,
decides typed cases from the evidence, determines the verdict, then words each finding through
`Wording` and the [language catalogs](localization.md). The host supplies the ordered check list to
`culprit_checks::analyze`. It can register an external Check Kit check through the same entry point.

Engine knowledge declares which sources and fields a section may publish. Check Kit applies that declaration to live or retained observations. The resulting `GenericSection` or `JobsSection<JobEntryRow>` carries its source status, limitations and qualified rows. A shared report builds its sections again from its shared snapshot, so what is hidden there is hidden in them too. It names a section that came from an extension, but shows its content only if the engine declares that section. Desktop Health reads the same typed sections and renders each source’s coverage alongside the observations.

A section that is only labels and values is one `GenericDecl` beside its source: an ID, a title and the fields it may show. Every value has a type, and a shared report hides a private one whatever its key is called. A section that shows more has a type, a text and a screen of its own, and [a list](../crates/culprit-core/src/reports/sections/tests/own_screens.rs) says why. A new section fails a test until it is on one side or the other.

Every built-in check registers one typed set of requirements. For example, a scan without settings
cannot establish that configuration is healthy. Native callbacks supply the observations which the
declaration needs. The shared evaluator applies the same requirements during detection and when a
saved scan is assessed again.

The shared evidence evaluator checks sources and measurements. An unavailable mandatory source
blocks a complete assessment regardless of requirement order. Partial evidence may support a
positive finding. A finding carries a stable ID, plain-language title and summary, measured evidence,
safe fix and verification steps, and the severity, confidence and impact used for ranking.

Per-statement assessments retain the exact query ids measured, including measured zero WAL, JIT and wait counters.
Wait evidence names its category; another category cannot prove zero lock or network waiting. A measured zero
requires qualified coverage of that class and interval, a complete source read and exact runtime joins. Current
Query Store capture mode alone does not qualify historical recording; the native adapter keeps this coverage
unverified. A native scalar timer can measure only a subset of a class; its zero alone does not qualify absence.
Invalidating a counter also withdraws its class qualification, so removing invalid data cannot create
a measured zero. Aggregate locks can motivate investigation without identifying the slow executions or excluding
parameter sensitivity. Cached memory grants are sampled for discovery, then the captured
workload's hashes are read separately (at most 200), including zero grants; absence from the cache stays unknown.
SQL shape and a disabled READ_COMMITTED_SNAPSHOT setting identify a row-versioning candidate, not the lock owner or
resource. Aggregate read-lock waits cannot establish data-lock causality or exclude schema locks. Advice derived
elsewhere is not native evidence for an isolation change.
A plan regression compares the plans of one query. A scan reads a window of Query Store that is long enough for both
plans. A saved hour mostly has only the slower one, so the ledger keeps the plans of each query with at least a
thousandth of an hour's time for 24 hours, and the check gets them joined with those of its own hour. The slower plan
has to have run in the hour itself, and every share is one of that hour. After these 24 hours, an hour keeps only the
plans that another one has replaced since then, of at most 16 queries, for as long as its numbers are kept hour by hour.
So the finding goes on while the slower plan does, and it says until when Culprit can compare the two.
A plan regression retains a typed fast-plan baseline in the finding and digest. Recovery may use one later plan,
forced or naturally selected, only with fresh, sufficiently sampled runs inside the new window that no longer meet
the regression threshold. Losing an earlier variant alone never verifies recovery. Source failures, incompatible
measurements, locked checks and refinement into another cause still prevent a fixed verdict.
A source's recorded outcome decides whether it was read; a collector note never does. A check that observes its data
directly counts what it observed, and that data's absence is never a clean result.

Cumulative findings declare `VerificationBasis::CounterChange`: losing their counters is unknown, not proof of a fix, and exports ask for comparisons under representative load. This contract applies to built-in and embedded checks alike.

Verify and digest comparisons use `Report::finding_absence_problem` before treating a missing finding as fixed.
A capability lock, an unavailable or incomplete assessment, or a check that did not run cannot establish absence.
Positive findings from a partial source retain their assessment reason, so they cannot clear other observations from
that check. Statement checks also record the identities with complete measurements: an unrelated statement with
missing measurements cannot block verification of a measured statement, and a measured unrelated statement cannot
stand in for the affected one. Saved digests retain those statement identities and each finding's check. A completed
assessment or established inapplicability can confirm absence; a check missing from the assessments was not run.
The same guard consults the refinement trace: an observation absorbed or covered by another cause was reclassified,
so losing its old id is not proof of improvement.
Saved digests retain the originating check in `DigestFinding.check`, so a custom check namespace cannot borrow another
check's result.

Plan insights from [Plans](../crates/culprit-plans/src/insights) and registered owner rules analyze one plan for the plan viewer. The `plan-insights`
check promotes the ones that matter to findings. [Plan advice](../crates/culprit-core/src/analysis/plan_advice.rs) applies the selected scan's workload and
catalog to captured and fetched plans: the shared history/materiality rules set urgency, and the index checks'
coverage, filtered-index, INCLUDE and safe-rebuild helpers choose changes. Structural observations remain visible
when cheap or historical; small-table scans keep growth guidance. The adviser and fetched plan variants use the
displayed report's id, and a captured plan is reused only for its recorded `plan_id`.

### The evidence rules: what keeps a finding from being a false flag

Use the linked implementations for each check and plan insight. Their tests cover the limits of each claim.

Attribution is part of evidence for every signal. Keep an observed symptom separate from an established cause,
a supported explanation, a candidate and an unknown. Link affected statements separately from responsible
transactions or resource owners. Matching time, SQL text, a cumulative counter or an append-oriented key does not
establish ownership. A cause-specific setting or schema change needs evidence for that cause; otherwise the next
step collects the missing facts within the existing read budgets. In particular, index page-latch totals identify
an index's waits, not the page, latch mode, holder or query. Insert counts cannot distinguish last-page contention
from hot-row updates, and enabling insert pacing does not prove that remaining waits are resolved.

A check that finds too much work of one statement declares which work, with `work` in its `CheckDecl`. The measured row of
that statement then proves who did it, for a scan as for a capture and an incident. One rule for all of them, in
[Check Kit](../crates/culprit-check-kit/src/statement_work.rs), makes two exceptions: a statement that waited for others for
most of its time only had the trouble, and rows that share nothing but a hash can be several statements. A finding about
the shape of a plan declares no work, so its statement stays a candidate. Measured work makes a statement responsible for this
work and for nothing else, so the answer says just that, and that nothing shows whether others had to wait because of it,
unless the case has somebody who waited. That a scan can't say when most of the work
happened is a limit of the time and changes nothing about who did it. [A test](../crates/culprit-core/src/analysis/checks/own/tests.rs)
fails if a check that expects only a statement declares no work.

One read can't know what another read of the same incident proves. So whoever writes a sentence that doubts a statement
also hands in what is said once that is proven, as a [`Doubt`](../crates/culprit-protocol/src/derived_diagnosis/explanation.rs).
The [case](../crates/culprit-checks/src/case/doubts.rs) settles all of them after its last answer.

Missing evidence never raises a severity, clears a problem or creates a finding. [One test](../crates/culprit-core/src/analysis/checks/missing_evidence_tests.rs)
analyzes every demo scan again without each value and each source it has, so a check that reads more than its
declaration names fails there. The test also lists the checks that report nothing in any demo, which it can't judge.

A check whose number no reader gives is silent and looks fine, and its own tests fill that number by hand. So
[four more tests](../crates/culprit-core/src/analysis/checks/missing_evidence_tests/reach.rs) follow each engine’s readers
and the [binding](../crates/culprit-provider-roster/src/bindings) that fills its snapshot.
Neither a saved scan nor a test of an engine may hold what no reader of that engine writes. And each check has to report
on each engine that runs it, from a scan with only what the readers of that engine write. What is left stands on a list
with its reason. A check may ask only for signals that the engine knows.

| Rule | Where |
|---|---|
| A rate compared with a threshold needs at least an hour of data; a sentence that says "a day" needs 20 hours, otherwise it says what was counted and over how long. Runs said as they came: a burst is when it ran, in any window of an hour or more ("750 runs on Oct 11, 15:51–15:55 UTC"), runs on a few of the window's days are those days ("120K runs on Oct 11 and Oct 17", from the timeline's buckets), fewer runs than days a count ("1 run in the last 6 days"). A burst is graded on its total and never extrapolated to a day; a statement-level bar a day (chatty's 20K runs, an amount behind a severity) judges it at the rate it ran while it ran. | [`rate_per_day`](../crates/culprit-check-kit/src/evidence.rs), [`counter_rate_per_day`](../crates/culprit-check-kit/src/settings.rs), [`runs_of`](../crates/culprit-check-kit/src/workload_finding.rs), [`cadence`](../crates/culprit-model/src/workload.rs) |
| On a source of running totals (pg_stat_statements, performance_schema, the plan cache), a statement's share, time a day, runs a day and average are what Culprit's own scans measured, over 20 hours or more of them in which it ran, higher or lower than its totals, wherever a person reads them (titles, summaries, evidence, briefs, exports, the dashboard, the digest, MCP, the CLI, the app) and wherever they decide something (impact, grade, rank, which statements are heavy); the totals since the source began counting are said beside them where the two differ twofold, except for a recent entry, whose totals are those runs diluted. A statement that stopped never takes a heavy place of one that runs. A count kept since a reset (pg_stat_statements' evictions) is rated over the scans too, from the oldest a day or more back. A change shows between two scans (What changed), never in the totals, and a rewritten statement is a new entry. What the source keeps only in its totals (a part of a statement's time: its slow runs' excess, a spill, its waits; the rows a run handles) is said over them beside the scans' figures, and each figure (metric labels included) names what it is over, so the two periods aren't read as one. A grade takes its share and its amount on one basis. Slow runs known only from the totals are graded Low. | [`scans_of`, `cost_of`, `how_often_of`](../crates/culprit-model/src/workload.rs), [`query_impact`](../crates/culprit-check-kit/src/workload_finding.rs), [`evictions_baseline`](../crates/culprit-checks/src/history/trends.rs) |
| A verify step names a number a later scan can show moving, in the direction the fix moves it: a fix that cuts runs (a cache, a skipped or batched call, a pool's reset) expects fewer runs and less time, never fewer reads a run; one that makes each run cheaper, its time a run. On running totals it compares a scan taken when the change ships with a later one, What changed (and `culprit changes <connection> --since`) for runs and time, which is all What changed carries, the two scans' own counts for anything else (temp files, rows, planning time); the brief says the running-totals sentence once. A finding whose statements stopped has nothing to check unless they run again, and no export promises a re-scan shows it gone. | [`Shows`, `verify_between_scans`](../crates/culprit-checks/src/heavy_query/mod.rs), [`verify_between_scans`](../crates/culprit-checks/src/chatty_query.rs), [`gone_after_rescan`](../crates/culprit-checks/src/views/brief/codebase.rs) |
| No reads, no scans, nothing happened: a claim of absence needs a week of counters (a weekly job has had a chance to run). Counters performance_schema may have reset since the server started start over with its statements: there the week is the statement digests' own counting, never the server's uptime. For an index, a collector adds the days up over the restarts of a server, and nobody counts the time around a restart. | [`absence_is_supported`](../crates/culprit-check-kit/src/evidence.rs), [`watched_days`](../crates/culprit-check-kit/src/settings.rs), [`count_unread`](../crates/culprit-checks/src/ledger/unread.rs) |
| A statement that ran once, or stopped running, is history: its findings say so, are Low, rank low and get no index of their own. "Stopped" needs 20 hours of silence (and 20 of its usual intervals); under that the finding stays active and says how long it has been quiet. A finding on statements that stopped is told in the past and its fix creates nothing (a missing-index request too). | [`query_is_history`](../crates/culprit-check-kit/src/evidence/history.rs), [`query_quiet`](../crates/culprit-checks/src/refine/mod.rs) |
| Counters are named for what they cover: performance_schema's start over when its statements are truncated, so where the statements begin well after the server started they are "since the server started or its performance_schema counters were last reset", with no length and no rate a day. "The previous scan" is the scan just before; a baseline further back is "the scan on Oct 15 at 09:32 UTC". | [`since_phrase`, `counters_measure_a_day`](../crates/culprit-check-kit/src/settings.rs) |
| A number reads the same on every surface: the app's `format.ts` mirrors `culprit_model::format` (a tenth under 10 ms, ties rounded to even, a span of days never more than was counted and in hours under one), pinned on shared cases (`app/src/gen/format-cases.json`, checked by `bun run test`). | [`days`, `days_counted`](../crates/culprit-model/src/format.rs), [`days`, `daysCounted`](../app/src/lib/format.ts) |
| A captured plan is compared with its own variant's runs and reads, where identified; statement totals across other variants prove no row misestimate for it. Many pages for one row can be large values or index maintenance, so pages alone never prove that a row estimate is wrong, establish a lookup count or justify statistics/index/forced-plan changes. A residual filter beside high page counts needs actual operator measurements first. A handful of runs with one outlier is said as their total and slowest run. Plans retained in the app keep the measurements they were opened with across later scans and connection/window switches. | [`captured_plan_variant`](../crates/culprit-model/src/workload.rs), [`cheap_plan_runs_in`](../crates/culprit-plans/src/insights/mod.rs), [`residual_read`](../crates/culprit-checks/src/heavy_query/fix.rs), [`finding_step_share`](../crates/culprit-checks/src/views/brief/plan_share.rs) |
| A unique-key equality lookup's estimate of one row doesn't depend on statistics. Its stored XML alone is no reason to refresh them; statements that do rely on the stale statistics are linked as evidence. | [`only_unique_lookups`](../crates/culprit-checks/src/stale_statistics.rs) |
| A number that can't be a count (negative, or too big) is missing, never 0. SQL Server reads that decode their rows with `decode_rows` or `decode_row` keep the row without an optional count, and leave the row out without a required one. The coverage names the column and how many rows had it. A source without some of its rows is partial, so nothing is concluded from what it doesn't list. An ID out of range fails the read and is named, because a missing ID often has a meaning of its own. A missing column or a wrong type fails it too. | [`decode_rows`](../crates/engines/mssql/knowledge/src/row.rs), [`UnreadCount`](../crates/culprit-model/src/coverage.rs) |
| Tables absent from a collected catalog, whose statements are all history, get no fix against those tables, on every query finding. A missing catalog proves no absence. | [`table_gone`](../crates/culprit-checks/src/indexes/mod.rs), [`IndexChanges`](../crates/culprit-checks/src/plan_advice/catalog.rs) |
| A claim about a cause is the engine's own verdict, never inferred from a plan's shape ("stops a seek" needs SQL Server's Seek Plan warning). | [`implicit_conversion`](../crates/engines/mssql/portable/src/plan/rules/query.rs) |
| A saved statistics warning describes compilation time, not current freshness. A seek key does not establish a histogram on that column (SQL Server builds it only on the first statistics key). Current catalog facts stay separate, and verification needs a newly compiled plan. A planner cost default alone justifies no setting change. | [`missing_statistics`](../crates/engines/mssql/portable/src/plan/rules/statistics.rs), [`warnings`](../crates/culprit-plans/src/insights/assessment.rs) |
| Call counts do not establish a timer, how many application instances called, or transaction boundaries. Statistics maintenance is named as maintenance, and a valid empty maintenance showplan is absent operator data rather than a parse failure. | [`chatty_queries`](../crates/culprit-checks/src/chatty_query.rs), [`mssql_statistics_target`](../crates/engines/mssql/portable/src/sql_helpers.rs), [`updates_statistics`](../crates/culprit-plans/src/insights/catalog.rs) |
| A type mismatch is a column the engine converts implicitly to match a value of another type, in the plan that runs now. | [`converts_column`](../crates/engines/mssql/portable/src/plan/conversion.rs), [`current_conversions_in`](../crates/culprit-plans/src/insights/predicates.rs), [`apply_changed_columns`](../crates/culprit-checks/src/plan_catalog.rs) |
| An index is advice only for a filter that keeps a small share of the rows read; past that, the scan is the right plan and the advice is to read less. | [`INDEX_KEEPS_AT_MOST`, `kept_share`](../crates/culprit-model/src/plan/portable.rs) |
| A setting is changed where the server runs: SQL on a server you manage, the platform's control on a managed one, and never to a lower value than it has. | [`setting_change`](../crates/culprit-check-kit/src/settings.rs) |
| Severity needs an amount, not only a share: a large share of a quiet database's time is still a small number (Medium needs a minute a day of database time, High ten). Time spent since a recent change is rated over its own hours. Over a window of unknown length the amount is unknown, so the finding is Low; so are rows read in full when no share of the database's time is known. Counts are rated by what they cost (a chatty statement's round trips at about a millisecond each). An average over one or two runs that hides the spread is said as what they took ("one run waited 10.5 s"). | [`severity_for_time_of`, `severity_for_impact`](../crates/culprit-check-kit/src/workload_finding.rs), [`severity_for_recent_time`](../crates/culprit-check-kit/src/evidence.rs) |
| A number counted for the whole server (instance waits and compiles, server-wide connections, InnoDB's lock time, another database's consumers) is said as the server's and isn't graded on this database, unless this database's own statements show it. | [`grade_on_evidence`](../crates/culprit-core/src/analysis/checks/pressure/health.rs) |
| A check whose finding is about the server (row and metadata lock waits, checkpoints, connections) may say "checked, nothing found" from the server's own numbers. Each number it reads must be measured, finite and not negative, and must have been counted for an hour or more; how many connections are open now is the one kind that needs no period, and never enough alone. The source that reads a number says for how long it was counted, in the same read: InnoDB's counters since the start, the busiest moment since `FLUSH STATUS`, checkpoints since `stats_reset`. Where it can't say it (somebody may have emptied performance_schema, a login sees no reset), the answer is "not enough evidence". The check's answer says that it is about the whole server and how long was counted. The number itself stays ungraded for one database. | [`whole_server`](../crates/culprit-check-kit/src/evidence/requirements.rs), [`Signal::counted_for`](../crates/culprit-model/src/resources.rs), [`date_metadata_locks`](../crates/engines/mysql/knowledge/src/scan/pressure.rs) |
| An optimizer's default guess isn't an estimate (MySQL's fixed `filtered`, PostgreSQL's default selectivity), and what the runs measured outweighs what the plan estimated. A statement whose filter only a guess describes is not assessed for a missing index, instead of cleared. | [`fixed_filtered_guess`, `GUESSED_SELECTIVITY`](../crates/culprit-model/src/plan/portable.rs), [`measured_keeps_few_in`](../crates/culprit-checks/src/indexes/filtered_scan.rs) |
| Returned-row totals under a LIMIT do not measure its filter: grouped runs can have different limits, and one sample's literal establishes no common cap. Actual operator counts can still establish selectivity. Prepare recomputes its inferred selectivity marks, withdrawing saved marks when today's evidence doesn't support them. | [`mark_measured_kept_plans`](../crates/culprit-checks/src/indexes/filtered_scan.rs), [`scan_groups`, `mark_measured_kept`](../crates/culprit-core/src/analysis/checks/indexes/filtered_scan.rs) |
| Index keys come only from conditions an index can seek on: a plain column compared with a value. An OR across columns, `<>`, two columns compared, arithmetic or a cast on the column, a hash join's bitmap probe give none. | [`seekable_columns`](../crates/culprit-plans/src/insights/predicates.rs), [`predicate_columns`](../crates/culprit-check-kit/src/predicate_columns.rs) |
| Statements a driver or a pool sends (BEGIN, COMMIT, SET, DISCARD ALL, `SELECT 1`) aren't the application's: no N+1, no "find it in the code". | [`is_session_statement`](../crates/culprit-model/src/sql/session.rs) |
| A plan insight states a share of the plan's work only where it measured one, under the same rule as a step's share (and its text with it); a rule's own weight is not shown as a share and raises nothing. | [`stated_share`](../crates/culprit-plans/src/insights/mod.rs), [`no_share_reason`](../crates/culprit-plans/src/export/shares.rs) |
| A plan's numbers say what they are: rows read are what the engine reports, or a table's size only for a scan that reads it in full; estimates are compared with actual rows for the runs that happened; a step's share is of what the plan's costs add up to, and none is stated beside a step MySQL puts no cost on, for a step whose cost rests on a guessed estimate (on it, below it, or a loop's outer side: the inner side of a nested loop over `= ANY($1)`), or in a plan that does no real work. The reason for none is the true one: a plan whose costs rest on a guess, whose runs far exceed its estimate or read a whole table, is not "cheap". A whole-table read is said as the reason only where it can matter: a table of `SCAN_ROWS` rows or more (or that many read over the step's runs), not the engine's catalog; all 2 rows of `pg_database` get the plain cheap-plan note. | [`rows_read_total`, `misestimates`](../crates/culprit-model/src/plan/portable.rs), [`shares_note_in`](../crates/culprit-plans/src/export/shares.rs) |
| A plan's step is where a statement's work is only in a plan that does real work (a measured run of 10 ms, or an estimate of what reading about 10K rows costs), and only for runs measured cheap (under 10 ms, a few pages per row, rows near the plan's estimate, no table read whole) is a statement's time "how often it runs". A step's share of the plan is stated only there, on every surface (brief, exports, the plan viewer, the CLI's tree, MCP). Advice for a step (a covering index, a sorted index, an index for a scan) follows the plan's own rule for that step. | [`does_real_work`, `cheap_plan_runs_in`](../crates/culprit-plans/src/insights/mod.rs), [`finding_step_share`](../crates/culprit-checks/src/views/brief/plan_share.rs) |
| A plan's own missing-index request is a finding unless one for the same table and key exists (the server's list empties on a restart). | [`missing_index_serves_scan`](../crates/culprit-checks/src/refine/mod.rs) |
| No index, statistics or rewrite advice on the engine's own objects (`sys.*`, `pg_catalog`, `information_schema`, `performance_schema`, `sqlite_*`): nothing an application changes. | [`on_system_objects`](../crates/culprit-plans/src/insights/mod.rs) |
| A statement's share is graded as the source allows: where entries count from different moments (the plan cache counts each plan from its compile), a statement claims at most its share of the time an hour, so a plan cached for a month doesn't outweigh one compiled an hour ago by its age. | [`share_of`, `share_weight`](../crates/culprit-model/src/workload.rs), [`query_impact`](../crates/culprit-check-kit/src/workload_finding.rs) |
| One cause, one finding. | [`refine_all`](../crates/culprit-checks/src/refine/mod.rs) |
| A finding's share of database time counts every statement it lists, also once refine folds another finding into it (the share of all of them, not the larger of the two). Recalculation requires complete linked evidence and compatible measurement semantics. | [`Absorption`](../crates/culprit-checks/src/refine/merge.rs), [`share_of_listed`](../crates/culprit-checks/src/refine/mod.rs) |
| A caveat adds to the finding: no sentence of it repeats the summary or the fix. | [`no_caveat_repeats_the_summary_or_the_fix`](../crates/culprit-workspace/tests/invariants.rs) |
| An index finding lists a statement only where its fix serves it: one whose captured plan reads the table some other way (a hash join's side, a filter on another column) isn't listed. On MySQL, the rows a statement examined against the table's rows say whether it reads it whole (half or more a run) or through an index (under a tenth). A fix's cost says "this index" only beside the SQL that creates one. | [`through_foreign_key_in`](../crates/culprit-core/src/analysis/checks/indexes/unindexed_fk.rs), [`examined_reads_whole`](../crates/culprit-checks/src/indexes/scan_heavy.rs), [`write_cost_of`](../crates/culprit-core/src/analysis/checks/indexes/mod.rs) |
| An event session a fix starts is one session for every finding that asks for it: created only where it isn't defined, started only where it isn't running, and the SQL says how to drop it. | [`event_session_sql`, `event_session_drop`](../crates/engines/mssql/knowledge/src/error_capture.rs) |
| Fix SQL must never damage what exists: rebuilding an index keeps its uniqueness, filter, key order and included columns, or there is no SQL. | per fix |

[`MeasurementContext`](../crates/culprit-model/src/time.rs) records database identity, source,
[scope](../crates/culprit-model/src/measurement.rs), period, reset marker and the execution
population when the source identifies one.
Providers record the observed database name and routing host/port (or socket directory), or SQLite's canonical file
path and, on Unix, its device/inode. Routing identity does not establish a physical-server UUID: DNS aliases,
proxies and a replacement database at the same endpoint remain limits unless the engine supplies an incarnation.
Credentials never enter the identity. No new database queries are needed to capture it.

Workload periods distinguish selected history, cumulative counters, observed scan intervals, samples and instants.
The requested window does not invent source history; rates use the actual measured duration. A cumulative reading
is dated by collection, not its last query execution. The oldest cache/digest entry is not a source-wide reset.
The [time model](../crates/culprit-model/src/time.rs) decides which measurements can be compared through
`series_comparison`, `counter_transition` and `report_comparison`.
History, query activity, changes, baselines, verification and digests use these contracts. Different endpoints,
sources, scopes or incompatible windows cannot establish a trend or verify a query finding's disappearance.

Every provider, including a plugin, binds the scan's `DatabaseIdentity` with
[`bind_identity`](../crates/culprit-core/src/measurement.rs). A
scan without identity, or whose location is unknown, compares with nothing: a database's name alone never says which
server it is on. A workload's period is said once, by its provider, in its own fields (`windowed`, `window_start`,
`window_end`, `window_hours`: what each source's start and end mean differs, a reset, the oldest cached entry, a
window's edge). The typed measurement context comparisons read (`Snapshot::workload_measurement`) is worked out from
them each time, never stored beside them; preparation leaves a workload that doesn't isolate this database
unassessed, and a length its bounds contradict unknown.

Cumulative query evidence keeps its dates. `Workload::over_scans` uses complete intervals for shares and averages;
when those intervals have gaps or end before the latest scan, `ScanSpan::phrase` dates them explicitly. A more recent
interval with known query-counter growth but incomplete database totals is separate `StatementActivity`: observed
calls (a lower bound after evictions), never an inferred daily rate, average or share. `StatementAssessment::cost`
holds this `StatementCost` for every statement. The UI, the command line, MCP and the briefs all read it, and none of
them divides a total by itself.

Storage counters carry their own `FileIo::context`, `scope`, `stats_reset` and `write_operation`. PostgreSQL before 16 measures
data reads per database, while `pg_stat_io` and WAL are shared server sources. WAL syncs are flushes, not writes.
An unknown source reset remains unknown.
A reset of database, background-writer or archiver statistics never supplies the WAL source's period.

The [health check](../crates/culprit-core/src/analysis/checks/pressure/health.rs) applies these rules to counters.
Preparation corrects saved and fresh counters, honors `Snapshot::options` for dated samples, and keeps shared or descriptive ratios ungraded. Azure CPU/I/O/log/worker assessments require 30 minutes of actual 15-second samples with at least 80% coverage per dimension; allocated cache memory is contextual. After refinement, queue and cleanup colors come from final findings. The app's query/table/storage/replica colors also use those findings instead of independent thresholds. Query Store compilation history is exact and separate (`QueryCosts::compile_history`). Cloud episode assessments require contiguous timestamps, preserve the actual fetch period, and are cached per database and period.

### Views built on a report

[Portable views](../crates/culprit-checks/src/views/mod.rs) build the dashboard, scheduled digest,
index advisor, agent brief, drift, history comparisons, cleanup and wait explanations.
[Core](../crates/culprit-core/src/analysis/views/mod.rs) supplies the native report adapters and
engine-specific views. Both read the report and follow the same evidence rules. Only analysis adds
findings.

Renderers consume derived views from Rust. The [plan view builder](../crates/culprit-plans/src/view/mod.rs) produces `Plan.view`, including normalized executions and row
comparisons, measured operator time, displayable shares, actual-run facts and explanations from the same helpers the
briefs use. Scan preparation, imported plans, on-demand plans and live progress all attach it at their engine boundary.
The projection is output only: deserialization ignores a saved projection, including an older schema, and analysis
rebuilds it from the collected plan. In-flight plans retain their collected counters but get an estimated projection;
partial execution is not a completed measured run. TypeScript maps these facts to layout data without repeating the
analysis. Browser fixtures are generated with these same Rust functions and checked against them.

A measured plan records its native execution protection only after confirmed cleanup. Imported and retained plans
leave this unknown; the UI does not infer rollback or read-only execution from the engine name. Briefs consume
`FindingFacts::advice` for runtime-evidence requirements, application routes and verification intent. Translated advice
and SQL comments never choose those routes.

Plan calculations read typed portable facts from Model and typed native companion facts from the plan's owner.
Registered codecs populate them from the native document. Display properties remain available for inspection. Timing, memory,
worker counts, selectivity, execution modes, compiler verdicts, candidate indexes and output columns retain their
units and precision without parsing display labels. Native collection and normalized-plan deserialization treat
invalid numeric evidence as unknown; a measured zero stays distinct from a missing counter. SQL Server's lightweight profiling withdraws its unrecorded timing placeholders at
its collection boundary.

Native accessed-row facts separately retain estimated rows per execution and complete actual worker totals;
estimated fallbacks in display-oriented `rows_read` cannot establish measured access. Relational-input diagnostics
compare serial, qualified access and output populations to distinguish accessed volume from kept-fraction errors.
A single completed native TVP table scan can establish consumed input only when every ancestor also has exact
serial-execution proof and consumes the full input. Filtered rows and final aggregate output stay separate.
Access counts alone cannot establish full input or harmful cached-cardinality reuse; parallel, early-stop and
incomplete scope remain unresolved. TVPs, local variables, temporary tables and functions retain their native kind-specific advice;
filter/spool evidence cannot generate persistent-table DDL against those inputs.
The same completed-input decision can enrich a measured oversized execution grant when the TVP is below the
selected memory-consuming operator. This retains the input and grant as separate measurements, adds no source
query and does not establish grant sizing or concurrent pressure. Other branches and incomplete input evidence
keep the ordinary grant explanation. Nonfinite and negative memory measurements never authorize a warning.

A TVP loop diagnosis can cross a deferred scalar computation whose native plan omits runtime counters only with
explicit serial operator metadata, unchanged estimates and independently qualified input, loop and inner-access
populations. The scalar's missing rows and executions remain unknown. Sorts require their own matching measured
population; conflicting counts, parallel metadata, filters and row goals cannot authorize this traversal.

Every plan and plan step carries its facts: the engine's parser records them from the native plan, and a provider that
plugs in either fills them in or supplies the native document to the registered codec through `culprit_plans::read_plan_in`.
A fact the parser doesn't know is unknown; a display property never stands in for one, and a saved plan without facts
is refused. Preparation updates typed facts and their inspection strings together, withdrawing stale derived
annotations. Catalog enrichment requires an unambiguous table/index identity; an unqualified name shared by
schemas cannot establish one. Column-type context retains schema and target type, and aliases resolve only where
their physical table is known. Redacted exports mask SQL values in typed facts as well as in properties, while
preserving measurements and PostgreSQL's structural SubPlan references.

`dashboard::refresh` applies the admitted engine's session policy to a live read and returns `DashboardLive`
(dashboard, sessions, optional error). Blocking and the dashboard use the same `SessionActivity` classification.
Desktop polling calls `workspace.execution().dashboard_live(...)` and shares the CLI's grading, attention and
headline rules. The cold dashboard is pinned to the displayed report, and a reply from a previous connection,
report or selected window is discarded. A failed read clears current measurements. Incomplete visibility cannot
establish zero blocked sessions. MCP returns the original numeric signal values, leaving rounding to its consumer.

PostgreSQL and YugabyteDB share HypoPG wire operations, with read-only/trust checks before virtual-index registration
as well as planning. Native YSQL omits heap enrichment and retains the virtual-index label through native parsing and
replay. Connection Manager workers are refused before invoking HypoPG: session-memory indexes must not cross logical
clients on a reusable physical backend. The provider's observation deadline bounds the complete native operation.

### Fleet decisions and notification history

[Warehouse replay](../crates/culprit-warehouse/src/replay/fleet.rs) collects the row facts.
[Protocol](../crates/culprit-protocol/src/warehouse_fleet.rs) publishes them with one
`needs_attention` decision. Consumers use that decision for attention counts, sorting and filtering.
The newest analysis of a database says how fresh a row is and which findings it has. It doesn't know every open incident,
because it can be about another read, or come from a readable copy that is fine. So one more question asks for the
[open incidents](../crates/culprit-warehouse/src/replay/fleet/open_incidents.rs) of the databases on the page and of every
server. A row counts those of its database, and `at_the_server` names those of the server on which the newest poll saw it.
Only that poll says on which server a database runs. If the login can't see the server, the row says nothing about it.
If one answer of the archive can't hold them all, a second question leaves out the other servers. It reads at most four
answers. If that isn't enough, the report has the gap `open-incidents-not-read` and says so in a sentence.
`recent_changes` counts observed changes. `recent_regressions` counts the subset supported by evidence of worsening.

The [notification evaluator](../crates/notify/culprit-notify/src/evaluator.rs) requires an installed engine
for every incident, finding and regression. Availability alerts can describe a source outage before its engine is
known. Observation times must be valid RFC 3339 timestamps. The evaluator orders windows by UTC instant.
Different offsets or timestamp precision cannot extend a streak. Within a batch, an active finding wins
a tie with an inactive copy, and a degraded reading wins a tie with a healthy reading.
A healthy reading must be strictly newer to clear a degradation. A repeated regression keeps its earliest
observation in the batch, including when a later copy falls inside the notification horizon.

For a finding that needs several windows to trigger, the triggering window supplies the engine,
environment and database presence for both the alert and its resolution. Later observations advance
the clock without replacing those details. A resolution never carries the opening query.

An incident that ends because it goes on in another one is no resolution. Its row names the other incident, and the
event says "goes on" with the connection of that one. "Has resolved" comes once, when the other incident ends. The
journal remembers whose alerts an incident took over, so its first alert says so. Rows that go on elsewhere are evaluated
before the others of their batch. If one batch brings both, only the incident that goes on alerts.

An incident that was over at once, such as a deadlock or a failed job, has one message with the time at which it happened,
and no all-clear. The event says "happened". Its row has the column `Happened`: the trouble, how often it happened and when
it did for the last time. The [rule for these messages](../crates/notify/culprit-notify/src/evaluator/moments.rs) goes by
the trouble and not by the incident, because each deadlock has an incident of its own. Two deadlocks are the same if they
have the same pattern and the same tables. After a message about a trouble the next one waits for 48 hours and then says how
often it happened since. The 48 hours count from the message, or else a job that fails every night would be told only once.
What happened more than 24 hours ago brings no message, and counts if it happens again. A row without the column is from a
collector before this version. It brings no message and counts for nothing.

A route names the categories it wants. A deadlock has the category `deadlock` and is an incident too, so a route for
`incident` has all incidents and one for `deadlock` has only the deadlocks. Every route that matches gets the message.

An alert names a statement as its case does. The batch gives its text, its kind and the status of the case, which are
the columns `Sql`, `SqlKind` and `AttributionStatus` of the [ranked answers](warehouse-queries.md). The sinks print what
the statement is before its text, because a statement that only waited isn't the cause. If the batch calls a statement
responsible that the status doesn't confirm, the alert says that it may be. A query that became slower is named as that.

A complete assessment records the latest time it covered for each resource. This lets a restart reject
older findings even after a resolution removed the last active finding. The
[notification journal](../crates/notify/culprit-notify/src/store.rs) uses `culprit.notify.v7` for every
write, including an empty history. It requires the assessment map even when empty. An incompatible
`notify-dedup.json` follows the discard policy for invalid state. The first accepted delivery run
replaces that state with a warning. A dry run or a rejected update leaves the file unchanged.
A missing engine needed to replay a delivery or resolve a finding stops the update and preserves the journal.
Drain pending notifications before switching versions. An incompatible journal cannot restore
pending deliveries or prevent repeat alerts.

## Desktop request lifecycles

The desktop carries `name` and `preference_scope` together for report selection, scans and verification.
Workspace resolves both against a single saved row and checks its revision when publishing a result.
The scope identifies a saved target for preferences and stale requests. It grants no access. Each
[report request](../app/src/lib/report-requests.ts) also owns its callbacks so a late reply cannot replace
a newer request, including a return to the same selection.

The admitted engine's policy validates session identities before resolving a provider or its credentials.
SQL Server, PostgreSQL and MySQL use numeric IDs. YugabyteDB requires the node, backend PID and backend
start time together. The
native provider, Workspace progress/actions and suggested termination SQL use the same identity parser. The provider
then verifies the current database, node, backend start and direct-client ownership before signaling a session.

YugabyteDB command progress also pins the statement start time before reading native index, ANALYZE or COPY views.
Targeted global activity/progress predicates compare the native `server_uuid` directly with a constant UUID: wrapping the
column in text normalization prevents node pruning and makes a targeted read depend on unrelated nodes.
The shared SQL lexer selects the current command: YSQL's progress function can expose retained COPY counters through
other command views. A COPY row must still be IN PROGRESS; hidden activity and reusable pooled workers cannot
authorize counters. Index totals remain estimates of table rows, and COPY transfer/transaction counters never become
an overall completion percentage. Command progress needs no estimated plan; optional-view failures retain activity
with an explicit limitation.

`app/src/lib/store.ts` owns UI state and navigation. `report-requests.ts` owns a report's cache → scan lifecycle,
including loading, selection, refresh errors and sidebar refresh. Every open or manual scan gets a distinct owner
from `requests.ts::LatestRequest`, alongside its connection and window. Changing either target invalidates that owner;
returning to the same target never revives an earlier response. Superseded promises may finish, but cannot publish
results or errors, clear a newer spinner, or launch another scan. Connection and saved-query lists have independent
owners. API initialization is shared and retries after rejection. View-local effects retire their callbacks on cleanup.
This ownership governs UI publication; the desktop invocation itself remains bounded by the backend execution policy.

Cloud search also cancels its native work when its inputs change, a new search replaces it, or its panel closes.
The desktop API registers each request before dispatching the async search; registrations preserve user order.
`app/src-tauri/src/commands/discovery.rs` keeps one owner per window and drops superseded futures, releasing the shared search
gate and terminating their owned CLI process trees. A late invocation or cancellation cannot replace or cancel a newer
request. Window destruction retires its search too; other windows and CLI searches remain independent.

## Extending Culprit

Implemented provider coverage is indexed in [Engine parity](parity.md). The unimplemented
[Oracle provider design](design/oracle-provider.md) is maintained separately from supported-provider documentation.

- **A check** goes with its evidence owner. Generic rules use the shared Check Kit contracts. Native scan
  composition registers them in order. Engine checks belong in the engine's knowledge crate and contribute
  a [Check Kit declaration](../crates/culprit-check-kit/src/check.rs).
  Pin its stable finding ID, positive evidence and false-flag controls. Name the check in its
  owner's `check_list.rs`. A check that only one engine has also goes into the list in that engine's `own_checks.rs`,
  which says [what it reads and where it comes in the order](../crates/culprit-check-kit/src/own_checks.rs). A test fails
  if it's missing there. Give the name of a shared check a row in
  [Core's table](../crates/culprit-core/src/analysis/checks/mod.rs): without the row Core doesn't compile. A shared check
  whose evidence some engines lack is declared `OptIn`: each engine that runs it lists it in its Knowledge crate's
  `analysis_policy.rs`. Every shared check has a row in the
  [table of engines](../crates/culprit-core/src/analysis/registry/tests.rs).
- **A refine rule** selects evidence and an outcome before it applies state or renders prose. Register
  built-in policies in [Checks](../crates/culprit-checks/src/refine/mod.rs). Bind native behavior in
  [Core](../crates/culprit-core/src/analysis/refine.rs). An external `Refine` returns its decisions from
  `refine_traced_in`. Test both a supported relationship and the incomplete evidence that must leave the
  findings separate.
- **A prepare step** belongs in `preparation()` in the [native pipeline](../crates/culprit-core/src/analysis/pipeline.rs).
  Correct only what the data contradicts, such as a plan older than its table.
- **A source** has one stable ID. Put the declaration, SQL, typed rows and interpretation in the
  engine's Knowledge crate. The provider binds acquisition and projects the owner declaration into
  its source inventory. The [source check](../dev/check-source-catalog.py) fails if the engine's list
  leaves it out. Keep unavailable counters as `None`.
- **A runtime provider** implements `ScanSource` and `QuerySession` for its scan and interactive operations.
  Implement `ProviderReads` and `Provider` with the additional capabilities it offers. Workspace exports all four.
  Return one `Box<dyn Provider>` from the registered factory. Use `Workspace::with_provider`
  with the engine ID and its `ProviderRegistration`. The [plugin test](../crates/culprit-workspace/tests/plugin.rs)
  exercises a provider through a full scan and checks refusals for unsupported observations.
- **A portable check** implements `culprit_check_kit::Check`. Open the admitted scan and its
  engine's policies with `culprit_checks::open_scan` and run the supplied registry with `culprit_checks::analyze`.
  A [native plugin](../crates/culprit-workspace/tests/check_analysis/plugin.rs) implements
  `culprit_core::Check` and joins the Workspace pipeline through `Workspace::with_check`.

### Adding an incident

A kind of incident is one declaration beside its rule. It has the limit, who can be responsible or why nobody can be
named, whether it's the trouble of one database or of the whole server, which read shows it first and which rows of a long
list that read brings, what the collector asks, how a later read shows that it's over, and the words. Nothing has a default,
so a kind that leaves one of these out doesn't compile. One that was over at once, as a failed run, says with that how its
time is found.

An incident of one engine is a [`DeclaredIncident`](../crates/culprit-check-kit/src/declared_incident.rs):

1. Put the declaration in a file of its own beside the row that shows the trouble, with what a case keeps of it. The read
   in `opened_by` has to run by itself, as described below. `responsible` says who can be to blame, and `names` how the row
   names each of them. If the server never says it, the kind is `Unnamed` with what is missing.
2. Add the module, and one line in the engine's list of kinds: `diagnostic_incident.rs` or `evidence/incident.rs`. On SQL
   Server, what a row of its operational reads shows goes into
   [`original.rs`](../crates/engines/mssql/knowledge/src/diagnostic_signal/original.rs).
3. Add a line to the `saved.jsonl` beside that list: what is saved of a case, a row that opens it and one just below the
   limit. On SQL Server it also names the dataset that has these rows. One test tries all kinds with these lines, so a kind
   needs no tests of its own for that.
4. Write the English messages under a prefix that the engine owns in `dev/catalog-owners.toml`, such as `incident.mssql.`.
5. Run `python3 -B dev/generated_bindings.py --write` and `python3 dev/catalog.py bundle --write`.
6. Prove it with what the server says, as described below. The row of step 3 only tries the declaration against itself.

An incident of all engines is a [`SharedIncident`](../crates/culprit-check-kit/src/shared_incident.rs). One about the
hours of a statement is an [`HourIncident`](../crates/culprit-checks/src/work_share/incident.rs). Name it in
[`shared_triggers!`](../crates/culprit-protocol/src/recipes/asked.rs), register it, and say in each engine's `questions.rs`
what that engine asks and which of its reads shows it. Then run the two commands of step 5 for it too.

A kind counts as proven once a test lets the collector run, causes the trouble and reads in the product who is
responsible. [every_trouble.rs](../crates/culprit-workspace/src/source_host/tests/startup/acceptance/every_trouble.rs)
causes each kind that all engines have, and its modules those that only one engine has. The kinds that still lack
one stand in `without_a_proof.rs` with the reason. `dev/budgets.toml` counts them, so that list only gets shorter.

A kind also has to open without anybody's help.
[opens_by_itself.rs](../crates/culprit-workspace/src/source_host/tests/monitoring/opens_by_itself.rs) makes a plan with
the standard schedule for each target that an engine has, and looks for the read that shows the kind first. A read that
answers a question counts too, if the case that asks it opens. The kinds whose read doesn't run by itself stand in
`not_scheduled.rs` with the reason, and `dev/budgets.toml` counts them too. The test believes the engine about which read
shows a kind. It doesn't ask for each release of a server, so a read that is approved for one release counts.

A kind of another engine than SQL Server is a [`Trouble`](../crates/culprit-read/src/scripted_trouble.rs) in the
`troubles.rs` of the engine's provider, such as
[PostgreSQL's](../crates/engines/postgres/provider/src/native_test_support/troubles.rs): what its server shows just below the
limit, while the trouble lasts and after it, and what a person then reads. That server speaks the engine's own protocol, so
the driver and the whole reader run. It refuses a statement that nobody has written an answer for, and the test names it.
Take each answer from a real server. Where there is none, take it from the documentation of the database and name the page
beside it. Then give the kind a line in
[at_the_wire.rs](../crates/culprit-workspace/src/source_host/tests/startup/acceptance/every_trouble/at_the_wire.rs), which
makes a test of it. The kinds of SQL Server have their tests in `seen_by_a_poll.rs`, for a poll, and
`shown_by_a_report.rs`, for a record of the server.

Such a test has the schedule of a user who configures nothing. As long as the read has no approved cost, that schedule
doesn't ask it. The read then stands in `NOT_APPROVED`, its tests end without a result, and its kinds count as unproven. A
test fails when somebody approves the read and leaves it there.

Some evidence is new to the collector and takes more than this:

| New | What it takes besides |
|---|---|
| Work that the hours of a statement don't have yet | A `HeavyMeasure`, and what the ledger calls it |
| Something that a poll of all engines sees | A variant of `DiagnosticSignal` in Core, and its rule in `culprit-checks` |
| A wait that only one engine has | A variant of `ActivityWaitClass` in Protocol |
| A type of recorded row in Core | An arm in Core's `DiagnosticSourceKind` and in `DiagnosticOriginalCondition` |
| A dataset of SQL Server whose rows open incidents | An `IncidentFamily`, and an arm in `incident_sample` and `explain_incident_row` |

The [trials](../dev/new_incident_trial) add one incident of each sort to a copy of the repository, count the edits and
leave out each one once. Every pull request runs them without a compiler. That proves that each step still finds its place,
that the count holds, and that a forgotten rebuild of the messages fails. At its end it names the steps that it didn't try.
CI's Lint compiles what all trials add at once, so a change to the form of a declaration that forgets a trial fails there.
Only the full run lets the addition open in a running collector, and proves that each of those steps fails when somebody
forgets it. No pull request does that, so run it after a change to a trial:
`python3 -B dev/shared_check_trial.py <scratch folder> --of new_incident_trial/one_engine --build`, and the same for
`all_engines`.

### Adding an engine

Start in `crates/engines/<engine>/`. A portable format can ship without a database driver. A shipped
native provider also needs the evidence, composition and presentation work below. The final column
identifies what validates each step. A reviewer still needs to check native semantics against
recorded observations and real source behavior.

| Work | Where | What catches mistakes |
|---|---|---|
| Define the portable owner | Put the profile, grammar, product recognition, codecs and native plan facts in `portable/`. Add the package to [Cargo](../Cargo.toml). | The compiler checks the contracts. Owner tests check format detection and refusal of mismatched evidence. |
| Register portable formats | Add the owner to [engines.toml](../crates/culprit-portable-roster/engines.toml), then run `python3 -B dev/engine-roster.py --write`. Review presentation order, comparison order and codec priorities. | The generator validates identities and priorities. `--check` detects stale generated Rust and Cargo files. Reviewers verify precedence on ambiguous input. |
| Declare native evidence | Add `knowledge/` for declared reads with the right that each one needs on each platform, typed facts, coverage, interpretations, checks, sections, messages and replay. Give a refused source a `SourceFailure` with the right for that source. Implement `OwnLogs` for logs that a person can supply. Use Model, Protocol and Check Kit contracts. Keep public formats in `portable/`. | The compiler checks types. Source-catalog and owner tests check registration, missing data, resets, scope and replay. |
| Answer for the engine | Declare `own_policies::ENGINE` in `knowledge/`. [`OwnPolicies`](../crates/culprit-check-kit/src/own_policies.rs) asks every engine the same questions about itself, such as which sources it has and what its waits mean. `None` is an answer as well. Core and Workspace find the engine through the generated list, so neither gets a line for it. A portable-only engine is classified in the [registry test](../crates/culprit-core/src/engines/own_policies.rs). The request roster controls admission independently. | There is no default to start from, so an unanswered question doesn't compile. Test both live and retained inputs in the Workspace suite. |
| Install a driver | Add `provider/` for the supplied credentials, read-only sessions, budgets and settlement. Implement `EngineProvider` and `Connect` in `host/`. Add the projection and provider declaration in [Provider Roster](../crates/culprit-provider-roster/src/bindings). Set `host = true` in `engines.toml` and run the generator to wire the [engine features](#selecting-engines) and Workspace registry. | The compiler checks the driver's associated types and every declaration field. The boundary check rejects engine dependencies on Core, rosters and other engines. The [interruption suite](../tests/support/interruptions.rs) covers cancellation, lost replies, time limits and native settlement. Exercise the featureless host and incomplete reads. |
| Publish contracts | Refresh the owner catalogs, [TypeScript bindings](#2-the-snapshot) and [dependency page](DEPENDENCIES.md#refresh-this-page). Verify CLI, MCP, desktop and browser behavior for the supported operations. | Catalog, binding, dependency and UI checks catch drift. Review the rendered wording and qualify native reads with live fixtures. |

### Extension proof

The [new engine trial](../dev/new_engine_trial.py) adds a small engine to a scratch copy and takes a scan of it through
the Workspace registry to a report and to a shared copy. Beyond the engine's own files and its application
binding, the trial permits one authored edit in shared files, the `engines.toml` entry. The generator updates
registrations and manifest sections. The trial engine has one fact and no checks of its own.
Run it with `python3 -B dev/new_engine_trial.py <scratch folder>`. It compiles Core and Workspace, and
the Guards workflow runs it for every pull request. The scratch copy also has what the other trials
add, such as the findings with a read of their own.

An engine answers a group of related questions about its facts, or none of them, and the table of answers names the
engines of each group. Every engine says which customer values its facts hold through
[`RequiredAnswers`](../crates/culprit-protocol/src/required_answers.rs), which has no defaults.

The external [seventh-engine fixture](../tests/seventh_engine_proof.rs) registers a test owner alongside
a separate SQLite-only roster. It exercises codec detection, the tagged companion, insights, comparison,
export, capture, and the check and section contracts. It refuses a companion tagged for a different
owner. Run these cases in the Workspace test binary with
`cargo test --locked -p culprit-workspace --test all seventh_engine_proof::`.
They cover plans, typed capture, analysis and localized messages.

The [structural proof](../dev/test_seventh_engine_touchpoints.py) runs the real portable roster generator
in a scratch tree. It checks that an owner with Portable and Knowledge but no host changes only its
roster entry and generated outputs outside its directory. It needs no generic Rust or UI edits.
The portable proof also checks that a duplicate tag fails before generation and that an authored edit
in generic plan code appears in the touchpoint count. The native service dependency graph is checked
separately by the [final architecture gate](#native-service-graph).

The [dependency checks](../dev/check-boundaries.py) limit who can import the native
reader and concrete providers. The [source checks](../dev/boundary_driver_reads.py)
require the measured live controls in provider modules and flag live limit declarations
in Knowledge or Portable. When adding an engine, keep deadlines for issuing queries
in the provider. Keep bounds used to validate saved evidence with the data owner.

### Reviewing a change that crosses engines

Trace one field from acquisition to a saved report and back. The [provider review](../REVIEW.md)
lists the questions to ask. These examples show what stays shared and where to make a change.

| Change | Owner and verification |
|---|---|
| An engine exposes a new measurement | Its provider reads it. Knowledge validates identity, scope, units, coverage and reset. Check a complete read, a partial read and a read carrying another source's identity. Replay must preserve each outcome. |
| An engine exposes a setting or a native source label | [MySQL Knowledge](../crates/engines/mysql/knowledge/src/settings.rs) accepts one server threshold and converts seconds to milliseconds. [SQL Server Knowledge](../crates/engines/mssql/knowledge/src/wait_policy.rs) identifies the interval store. Core supplies the admitted owner's policy. Test duplicate rows, missing evidence and a second engine with the same input. |
| A reader is cancelled or expires | [Read](../crates/culprit-read/src/snapshot.rs) owns the page lifecycle. The engine supplies the native operation and the binding to its result. Check cancellation while waiting and at the final page. |
| A report needs a different row order | [Evidence](../crates/culprit-evidence/src/original_projection/state.rs) authenticates the stream and original ordinals before any grouping or display limit. The report owner orders the admitted rows. Two originals claiming one position must fail. |
| A diagnostic signal ends | The engine interprets recovery evidence. [Protocol](../crates/culprit-protocol/src/diagnostic_revision/history.rs) owns the episode history and checks the transition. A replay must require the same observations and capture clocks as a live update. |
| A new owner joins the roster | Core binds the native types to the roster. Workspace selects providers and adapters. Use the external engine harness and inspect the files and packages affected by a small edit. |

The [boundary checker](../dev/check-boundaries.py) follows normal and build dependencies from
18 shared packages, including optional and target-specific paths. These packages must stay free of
Core, the concrete roster, engine codecs, Knowledge and providers. The browser intentionally includes
all six portable engines. The composition roots can name their implementations. When a binding
starts interpreting a counter or deciding which evidence is sufficient, move that rule to its owner
and verify all consumers through the same declaration.
The checker rejects direct native setting lookups and provider message keys in shared analysis.
Common wire markers such as the replica role come from the model catalog. A source scan can
flag a dependency on a name. The owner tests establish which observations justify a conclusion.

## Why this shape

Tools in this category take one of a few shapes. What decides between them here is what Culprit promises: it is run
against production, every finding must be true (a false flag costs the reader's trust), it covers several engines, and
anyone should be able to add a check.

| Shape | What it buys | Why Culprit doesn't take it |
|---|---|---|
| Each check is a script run on the server (sp_Blitz, a folder of SQL per engine) | A check is one query; easy to start | Every check touches production and needs its own permissions; nothing can be analyzed offline or tested on a fixture; each engine repeats each check; and a rule such as "absence needs a week of counters" is restated in every script. |
| Each check queries the database itself | No shared model to maintain | The same views are read many times, every check needs a connection, and a failing read fails the check instead of locking it with why. One read per source into a snapshot gives the checks a pure, testable input. |
| One set of checks per engine | No normalized model | Repeated implementations of missing-index or spill checks can drift between engines. A normalized snapshot lets a check be written once; the owner supplies its native evidence and policy. |
| Rules as configuration (thresholds in YAML, a rule DSL) | Thresholds change without code | The rules that keep findings true (rates only over an hour of data, the engine's verdict over a plan's shape, shared counters not graded) are logic, not thresholds; a DSL that can say them becomes a programming language without a compiler or tests. |
| Checks loaded at run time (dynamic libraries, WASM) | Extend an installed binary | Rust has no stable plugin ABI, and code loaded into a tool that reads production is a risk. An embedding application plugs in checks, sources and rules through the same traits at compile time (`Workspace::with_check`, `with_provider`, `Pipeline::with_*`); a WASM host could sit behind `Check` later without changing the shape. |
| Checks that register themselves (link-time lists, macros) | No list to edit | Which checks run, and in what order, is hidden. Explicit per-area lists are one line each, and `crates/culprit-workspace/tests/check_analysis/registry.rs` fails when a check is written but not listed, so the safety is the same and nothing is magic. |
| Requiring an agent on every database server | Continuous history | Interactive scans remain agentless. The optional background CLI archives provider observations from a network with database access; it does not install a server agent. Its recovery and analytical delivery are described in [Background collection](collector.md). |

An October 2026 experiment compared three checks (`xid-age`, `heap-table` and `unused-index`) to a
configuration language. On 18 snapshots, all 54 results matched after the evaluator gained an
expression language and 11 built-ins. Five built-ins duplicated evidence rules. A misspelled field
silently hid four findings, and the experiment still needed a way to word results. The Rust checks
share evidence rules, use typed inputs and render through the catalogs.

The same experiment found that automatic registration saved one list entry per check. Explicit
registration keeps the active set visible to the reader and to the registry test. Source collection
also benefits from one shared policy. The original four providers had 39 places deciding how to
handle a failed read. Declared sources and `Coverage::read` made that one decision.

The current split keeps portable plans independently usable in WASM and keeps native capture in the
provider. The earlier core monolith took 12.6 s to rebuild after a body edit compared with 5.0 s for
a checks edit (November 2026). These are historical timings. See the [extension proof](#extension-proof)
for the current source and manifest measurements.

## Testing

- `python3 -B dev/smoke-providers.py all` runs live collection against disposable PostgreSQL, MySQL, MariaDB
  10.6/10.11/11.8, SQL Server, TimescaleDB and YugabyteDB databases. Pass a fixture name (for example `mysql`) for
  one provider. The runner publishes random loopback ports, generates credentials, seeds synthetic statements and
  verifies catalog/workload collection, explicit coverage gaps under a restricted login, unchanged fixture data and
  the provider's timeout/cancellation cases. It removes only containers bearing that run's exact ownership label,
  including their anonymous volumes, on success, failure or interruption. PostgreSQL installs HypoPG only inside its
  disposable fixture. The `yugabyte-cluster` case also runs the four three-node failure/aggregation checks from
  `dev/yugabyte/cluster.compose.yml` in an owned network. The `ssh` case generates isolated OpenSSH keys and a
  PostgreSQL certificate valid only for `localhost`, verifying strict TLS identity through the tunnel and rejection
  of a mismatched hostname. Both cases are included in `all` and in CI's live database jobs.
  The runner compiles all test programs of the named fixtures with one Cargo command and then starts them directly.
  Cargo would compile the shared crates again for each other choice of packages and features. `--parallel <servers>`
  runs several servers at once within 14 GB of container memory ([`side_by_side.py`](../dev/side_by_side.py)); without
  it they run one after another. A failed server doesn't hide the others. `--pull` only gets the images of the named
  fixtures, which CI does while a job still fetches its programs.
  To iterate on one live case without repeating unrelated suites, add `--test <crate> <test-filter>`; repeat the option
  to run several selections in the same disposable fixture. Then only the named crates are compiled. A filter for
  `culprit-provider-roster` starts below `bindings::<engine>::`. A selection that executes zero tests fails the runner.
  Replication topologies are separate optional fixtures: `postgres-replication`, `postgres-16-replication`,
  `mssql-replication` and `mysql-moving-replication` create actual primary/replica pairs. The MySQL/MariaDB
  `*-replication` and `*-no-performance-schema` fixtures exercise multiple stopped channels, native failures,
  permissions and instrumentation availability. Broad test filters exclude optional topology modules unless their
  full module path is selected. CI runs these topologies in its live database jobs, keeping SQL Server
  work/cancellation observations as artifacts. See
  [collector qualification](collector.md#identity-storage-and-probes) for limits on what these tests establish.
  SQL Server page-holder compatibility requires genuine native task evidence, authenticated original receipts and
  confirmed shutdown, while preserving unavailable owners. On SQL Server 2022 and 2025 neither
  `blocking_task_address` nor `blocking_session_id` named a holder in 7,290 page latch waits (2026-12-23); Azure SQL
  Database wasn't measured. Compatibility does not establish a holder, contention contribution or production cost.
- `python3 -B dev/open_change_incidents.py` holds an `ALTER PROCEDURE` open on a disposable SQL Server while 3, 8 and 20
  sessions wait for it, with the whole collector beside it. Each run must store one incident. Its first answer must name
  the session, its statement with the procedure and without a value, and name or count everybody who waits, within 10
  seconds. Run it before a release.
- `dev/refresh-demo.py` renews the recordings that the browser demo and many tests read. The programs that write them
  (`crates/culprit-workspace/examples/*_sample.rs`) get the folder from it and read and write only there, never in the
  checkout where they were built. With `--fixtures <folder>` it renews a copy, so that the change can be read first.
- Every check and rule has tests on the demo snapshots (`fixtures/*-demo.json`, `fixtures/*.report.json`), including
  the cases it must not flag.
- What a person reads in each demo fixture (every finding with its evidence, fix, verify steps, caveats and brief, and
  every plan's insights) is one plain text (`culprit_workspace::reading`) compared with `fixtures/golden/<name>.txt` by
  `crates/culprit-workspace/tests/golden.rs`, so a fix that changes other findings' wording shows up as a diff; accept
  an intended change with `CULPRIT_UPDATE_GOLDEN=1 cargo test -p culprit-workspace --test all golden::`.
- `dev/postgres` and `dev/mssql` are Docker databases with planted problems. After changing findings or plan advice,
  run `python3 dev/refresh-demo.py`. It replays the saved reports in `fixtures/*.report.json`, updates their typed
  archives and writes the browser projections in `fixtures/demo/`. It also projects the curated inputs in
  `fixtures/report-sections/` without rewriting them. The browser reads the same SQL strings as the desktop.
  The CLI's JSON output is also a presentation and cannot replace a typed archive. Review the refreshed reports,
  dashboard, index advice, check metadata, plan insights and share samples together.
- `cargo test --workspace`, `cargo clippy --workspace --all-targets`, `cargo fmt --all`.
