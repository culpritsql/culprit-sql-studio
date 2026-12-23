# ClickHouse read ownership

This audit covers the ClickHouse pilot from `fd1fdc25e`. It applies the plan's
§3I allowance for typed native envelopes, registry composition, and deliberate
engine-specific UI panels. The source checks exercise the ownership boundary.
The Rust behavior and generated contracts are pending the warm gate.

## Stage 7 exit criteria

| Plan criterion | Production evidence |
|---|---|
| §9.1 Knowledge has a pure dependency graph | `crates/engines/clickhouse/knowledge/Cargo.toml` depends on Model, Protocol, Check Kit and its portable owner. The final architecture graph checks the allowed consumers and rejects Core, drivers and native I/O below Knowledge. |
| §9.2 The provider acts as the driver | `crates/engines/clickhouse/provider/src/client.rs` binds parameters, controls the HTTP read and settles shutdown. Its `collect.rs`, `live.rs`, and `telemetry.rs` run the declared reads, account for the budget and attach settled results. `execution.rs` sends the admitted user statement or the owner's EXPLAIN form. |
| §9.3 ClickHouse is the pilot | The change is confined to its read ownership and the shared binding points it uses. |
| §9.4 Read bodies, rows, and meaning | Knowledge `reads/mod.rs` declares 28 source entries. `reads/sql/` and the auxiliary identity, editor and EXPLAIN declarations own the SQL. `reads/rows.rs`, `health.rs`, `query_log.rs`, `recorded.rs` and `live.rs` under `reads/` own row decoding and bounds. Scan and background health use the same ordered declarations. Captured activity and focused request work use `Activity::READ`. Interactive `LiveProcesses::READ` declares its own projection. |
| §9.4 Native types by role | Knowledge `evidence/fact.rs` owns `ClickhouseFact`, its row/source key, measurement role and publication projection. `evidence/workload.rs` owns native query distributions and their placement. Core wraps them in `EngineFact`, `SnapshotNative` and the capture envelope. |
| §9.4 Engine-only checks | Knowledge `health/check.rs` owns the Kit declaration, decision and threshold. Core `engines/clickhouse.rs` binds it to the admitted snapshot; retained synthesis uses the same contribution. Knowledge `health.rs` provides dashboard status and wording. Neither Checks nor Core's check directories has a ClickHouse check. |
| §9.4 Investigations | Knowledge `health/original.rs` owns the condition, native family, scope eligibility, follow-up, and interpretation of its own receipt-ordered points. Core authenticates the original, routes by the typed condition and preserves the exact receipt and partition. |
| §9.4 Native half of the specification | Core `engines/clickhouse.rs` binds the Knowledge editor, archive, check, dashboard and guidance declarations. Portable `profile.rs` supplies query-inspection wording to the shared check. |
| §9.4 Sharing and redaction | Knowledge `evidence/{fact,activity,sharing,performance}.rs` owns the shareable native fields, SQL masking and identifier handling. Core `facts/publication.rs` selects the typed payload and serializes the declared projection of the authenticated observation. |
| §9.4 Recipe safety fingerprint | Knowledge `reads/recipes.rs::Recipe::templates` supplies each recipe's compiled SQL and the identity template. The provider hashes its fixed HTTP read settings, including read-only mode and the server-side limits, alongside length-prefixed SQL, package names and the resolved `ureq`, `ureq-proto`, `rustls` and `ring` versions. `dev/driver_safety_inputs.py` follows lock edges and the source gate checks the generated inputs. Registration compares the full policy, including selector, component and budget. Policy version 3 requires a fresh grant from version 2. |
| §9.4 Per-source front-door code | The collector's `native_capture.rs::DeclaredCaptures` opens the owner with its roster and uses the same Core registration for selected capture, analytical publication and retained projection. The CLI's `output/views.rs` dispatches the typed report and `output/observations.rs::current_request_work` renders its generic values. MCP, Evidence, and Synthesis have zero production ClickHouse references. The archive web composition root registers a warehouse adapter. |
| §9.4 Physical files and types | Five Core paths named below remain as explicit union bindings under §3I. There is no ClickHouse check/view directory in Checks, native SQL in the provider, or ClickHouse-read-specific file in CLI, MCP, Evidence, Synthesis or shared UI components. ClickHouse Studio panels under `app/src/engines/clickhouse/` are explicit UI consumers. |
| §16.3 Delete superseded engine interpreters | The separate retained operations `native_operations/clickhouse.rs` is deleted. Checked capture envelopes, typed fact and report joins, native registrations and output writers remain in their composing crates. Whole-tree deletion for other engines is outside this pilot. |
| §16.4 Flat Core namespace | The union still has the five explicit paths below and existing common import/re-export surfaces. The original whole-Core flattening is open. The pilot removes the separate selected-read dispatch module. |
| §16.5 Final prohibitions | The source graph gate passes, including all read compositions. Generic Model, Protocol, Check Kit, Checks, Collector, Evidence, Synthesis and MCP have zero production ClickHouse references. The repository-wide Core ratchets still read 112 helper calls, three prefixed portable fields and zero engine-named Profile result variants. The literal whole-tree zero target is open beyond this pilot. |

## Selected capture and current-request contracts

- Knowledge's `OperationalSource` is the canonical database/node family.
  `ReadScope::bind_operational` and `check_operational_header` enforce the
  part of the source contract reachable even with zero rows.
- Core's `CLICKHOUSE_OPERATIONAL_READ` binds the owner-supplied key predicate,
  header/row checks and retained projection. It reserves both exact operational
  keys, so a foreign admitted owner cannot fall through as a generic empty
  capture. Publication uses the same header and row checks before serialization.
- `CURRENT_REQUEST_WORK` supplies the exact source, session-database membership,
  actor/statement witness, and absence wording. The existing
  `CurrentRequestWorkProfile::ClickHouseProcess` is a saved tag. Its arms call
  the owner's declaration. The focused result still binds the original
  actor, clock, admission scope, partition, and coverage; an empty result under
  an unrelated source is refused on both native read and replay entry points.
- Capture, report and source-ID wire spellings are unchanged. Model now writes
  `ActivityScopeBasis.ts` through the canonical exporter, and the Core source-ID
  writer takes 21 ClickHouse constants from their Knowledge declaration.

| Active entry | Native declarations in `reads/mod.rs` |
|---|---|
| Scan catalog, workload, chronology | `Tables`, `Columns`, `WorkloadLog`, `LogTimeline` |
| Scan and database operational capture, in the order of the health reads | `NodeMinutes`, `ActivityMinutes`, `DiskSpace`, `PartMinutes`, `Failures`, `Parts`, `Merges`, `Mutations`, `Replicas`, `ReplicationQueue`, `DistributionQueue`, `AsyncInserts`, `ViewEvents`, `WorkerExecutions`, `DistributedRegressions`, `ExecutionPressure`. Database captures finish with `QueryFamilies`. |
| Node capture | `NodeMinutes`, `WorkerPool` |
| Recorded execution investigation | `RecordedExecution`, `QueryMetrics`, `PartHistory`, `PartRetention`, `PlanComparison`. Knowledge qualifies the optional history and comparison. |
| Process list | `LiveProcesses` for interactive live. `Activity` for activity capture and focused request work. |
| Auxiliary routes | `IDENTITY_SQL` binds the same native identity before and after bounded reads. `EDITOR_COLUMNS_SQL`, `EDITOR_DATABASES_SQL`, `SERVER_VERSION_SQL` and `explain_statement` serve interactive routes. `PLAN_AVAILABILITY_SQL` is part of the recorded-plan declaration. |

## Physical inventory

The counts below are case-insensitive ClickHouse occurrences in production Rust
code selected by the boundary checker's Cargo target and module walk. Comments,
unit test items and integration test targets are excluded. The counts include
wire names, feature names, imports and repeated typed references.

| Scope | Occurrences / files | Classified remainder |
|---|---:|---|
| Core | 438 / 27 | Source-ID exports (95), native import/export and registry (74), tagged evidence and checked facts (179), checked snapshot/workload/plan adapters (30), diagnostics and recorded focus (50), warehouse connection/window types (6), and redaction/signal dispatch (4 including the operational registry reference). |
| Workspace | 86 / 14 | `native_capture.rs` has two warehouse feature attributes and zero native source decisions. `registry.rs` selects the installed driver and its declared catalog. Warehouse config, credentials, onboarding, publication gates and adapter registration account for the store references. The two cloud-auth refusal arms in `connection/discovery.rs::resolve_cloud_target_in` are genuine connection policy outside the selected-read move. |
| CLI | 24 / 3 | `conn_cmd.rs` maps the CLI engine argument to an ID. `collect_cmd.rs` chooses the deployment asset writer. `sync_inventory_cmd.rs` binds warehouse configuration and credentials. None selects or interprets a ClickHouse source read. |
| Archive Web | 1 / 1 | `lib.rs` registers the warehouse read adapter in the composition root. |
| Model, Protocol, Check Kit, Checks, Collector, Evidence, Synthesis, MCP | 0 / 0 each | The source walk finds no production references. |

The five engine-named Core production paths are all at concrete host boundaries.

| Path under `crates/culprit-core/src/` | What it binds |
|---|---|
| `engines/clickhouse.rs` | `CLICKHOUSE_OPERATIONAL_READ` and `NativeEngineSpec` attach owner-provided checks, guidance, catalog, and dashboard data to Core types. |
| `facts/clickhouse.rs` | `CaptureEnvelope` checks the tagged selection/header and the host's target, partition and budget. It calls native witness and wording functions. The fact itself is declared in Knowledge. |
| `facts/clickhouse/validation.rs` | `description` and `capture_read` project the union's clock, scope, rows and custody into the owner's typed read. `check_header` and `check_record` call the owner's validators. |
| `facts/clickhouse/retained.rs` | `Projection` authenticates a retained envelope, borrows the typed point and binds the returned positions to original receipts and report fields. |
| `model/snapshot_pair/acquisition/clickhouse.rs` | `TryFrom<ClickHouseAcquisition>` assembles observations and the position-checked workload into the snapshot union. |

| Remaining Core references by role | Production files and occurrence counts, relative to `crates/culprit-core/src/` |
|---|---|
| Stable source catalog | `coverage.rs` 95 |
| Native import/export and registry | `engines/{clickhouse,mod,native}.rs` 9/6/3, `telemetry/mod.rs` 56 |
| Tagged facts and publication binding | `facts/{clickhouse/retained,clickhouse/validation,clickhouse,mod,publication}.rs` 12/11/60/93/3 |
| Checked snapshot, workload and plan assembly | `model/snapshot_pair/{acquisition/clickhouse,acquisition,workload_rows}.rs` 6/11/5, `model/workload/native.rs` 3, `{plan,plan_format}.rs` 2/3 |
| Request tag, original qualification and recorded focus | `telemetry/current_request_work/native.rs` 7, `telemetry/diagnostics/originals/{classifier,qualification}.rs` 5/3, `telemetry/diagnostics/originals.rs` 20, `telemetry/diagnostics.rs` 2, `telemetry/focus/recorded.rs` 13 |
| Warehouse DTOs | `{warehouse_connection,warehouse_window}.rs` 1/5 |
| Remaining Core dispatch | `redact/mod.rs` 1, `retained_synthesis/collected_evidence/native_operations.rs` 1, `signals.rs` 2 |

## Verification

- Source-only boundaries, 71 boundary and generated-binding self-tests, catalog
  ownership, generated driver input verification, rustfmt and whitespace checks
  passed. The source mutation tests cover inline and included provider SQL,
  restored Workspace source dispatch, and resolved driver inputs.
- Warm gate: run the ClickHouse Knowledge, provider and Core library tests.
  Run Workspace `native_capture::tests`, `collected_evidence::clickhouse`,
  `collected_evidence::current_request_work::clickhouse_`, and
  `evidence_publication::reader::clickhouse` with the collector enabled.
  Verify generated binding bytes, especially `ActivityScopeBasis.ts` and
  `source-ids.json`.
