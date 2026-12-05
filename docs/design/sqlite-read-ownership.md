# SQLite read ownership

Base `639f049b39b8317e8419a7d098fe4edc505aa397`, including the existing
SQLite declarations. The pilot treats explicit native union tags and registration
as composition under §3I. All Rust execution and generated-byte checks below
belong to the warm gate.

## Stage 7 exit criteria

| Plan criterion | SQLite evidence |
|---|---|
| §9.1 Knowledge layering | The target-unioned manifest graph has 19 packages under default, no features, and all features. Its workspace edges close over Model, Protocol, Check Kit and SQLite Portable. Core and SQLite Provider remain the two production consumers. The driver still uses the shared Core Provider and paging contracts. |
| §9.2 Driver and session | `provider/read.rs::FileReader` owns the read-only file, timeout, interruption, fence and settled close. `native.rs::CatalogReader` binds parameters, transfers nulls and cells, and limits rows and bytes. Knowledge `session.rs::Session` takes those bounded rows. Production provider SQL literals are limited to session setup and transaction control. |
| §9.3 Migration order | SQLite follows the completed ClickHouse source move on joined G86. MySQL, Jobs and pgwire carry their existing behavior. |
| §9.4 Read bodies, rows, meaning | `knowledge/src/{reads,catalog,file,scan,selected}.rs` own source membership, SQL, decoding, scan projection and selected row construction. Scan and capture share the schema, index, column, foreign-key and statistics decoders. Query-log coverage is an external framework input. |
| §9.4 Native types by role | Knowledge owns `SqliteAcquisition`, `SqliteFileHealth` and the selected typed rows. `SnapshotAcquisition::compose` checks the admitted owner before the Core adapter adds the existing native WAL tag. Selected rows bind into the existing generic telemetry record bodies. |
| §9.4 Engine-only checks | Configuration runs the Knowledge diagnosis over the admitted portable base. WAL and structured application-log checks use the owner's threshold, classification and wording. Core still supplies the native points and the Kit signal and finding bindings for those two checks. |
| §9.4 Investigations and retained reads | `SQLITE_FILE_READ` validates the ten bounded recipes. `SQLITE_WAL_READ` projects the observed WAL bytes into retained operational findings. SQLite's existing `SettingsOnly` catalog projector still withholds non-settings catalog synthesis. The selected catalog records reopen and validate, and carry definition hashes where original definition text was withheld. Rebuilding the full scan catalog from those hashes remains open. |
| §9.4 Native spec | Knowledge owns editor SQL, investigation membership, disabled-index restore advice, wait and replication wording, and the WAL baseline value. Core `engines/sqlite.rs` binds the registered reads, report/diagnostic contracts, typed statuses and archived coverage. |
| §9.4 Sharing and redaction | The selected owner emits catalog definition digests with unavailable SQL bodies, and only qualified file-setting values. The host checks both provisional and completed descriptions and reuses the owner on publication and replay, before handing rows to their existing export normalizer. File-health sharing only visits the tagged baseline reference. |
| §9.4 Safety fingerprint | SQLite's ten recipes retain version 1 and `Unqualified` safety admission. They use the existing bounded native file and read-only settlement contract. There is no built-in SQLite safety grant or whole-lockfile fingerprint to migrate. |
| §9.4 Front doors | Workspace uses `DeclaredCapture` for header, row and publication checks. Baseline lookup asks `operations::has_baseline_inputs`; it no longer looks for a particular engine's field. CLI and MCP need no SQLite source renderer. |
| §9.4 Physical files | The Core file names still include the explicitly typed acquisition, telemetry tag, redaction and publication adapters below. The SQLite configuration implementation has left Core. The two check-side bindings for WAL and logged errors remain. |
| §9.5 pgwire | No SQLite dependency or call path. The family migration is separate. |
| §§16.3–16.5 Final physical exit | Core helper calls fall by one after deletion of the SQLite native-failure stub. Portable-field and Profile-result ceilings hold at two and zero. The literal whole-Core zero target and the remaining SQLite check-side binding and rich catalog synthesis are open. |

## Physical versus semantic sites

The production module walk counts literal and identifier occurrences, including
typed tags, imports and feature names. From joined G86 to this cut, Core moves
from 262 occurrences in 32 files to 241 in 34. Workspace moves from 47 in five
to 46 in four. The provider moves from 104 in 11 to 74 in 11, and Knowledge
from 91 in five to 129 in nine. CLI remains seven occurrences in three files.
Model, Protocol, Check Kit, Checks, Synthesis, Evidence and MCP have zero.

- `crates/culprit-core/src/model/snapshot_pair/acquisition/sqlite.rs` pairs the
  admitted base with the owner-issued native value. `facts/sqlite.rs` is the
  existing tagged union arm. `facts/sqlite/selected.rs` binds the native rows
  into portable telemetry envelopes and projects the WAL row into the same
  snapshot field as the scan.
- `redact/sqlite/mod.rs` applies Core's common reference masker to that tag.
  `telemetry/publication/context/sqlite.rs` refuses use of the scan-only
  health tag as a selected-capture header.
- `analysis/checks/sqlite/{sqlite_wal,logged_errors}.rs` still binds Core
  provenance, the application-log window and evidence metrics. An absent WAL
  row contributes no file observation. Measured zero remains a WAL sample.
- The other Workspace SQLite references cover driver registration, path
  classification, file connection suggestions and the cloud-discovery
  refusal. The CLI references bind engine arguments and messages. The
  Collector's SQLite references belong to its own journal storage, separate
  from the SQLite source policy.

## Wire and validation

- Current snapshot version stays 67. Recipe IDs, version 1, streams, field
  names, and key derivation stay in place. Model now writes
  `CounterReading.ts`, and the Core union reaches `SqliteFileHealth.ts`
  through Knowledge. Verify both files byte-for-byte together with
  `SqliteFact.ts` and `source-ids.json`. The current demo, report and
  sidecar fixtures are candidates for the normal generated-contract check.
- The bounded whole-file scan retains its rollback-journal and WAL deadlines.
  Selected capture retains the original native transaction, recheck, explicit
  rollback and close before the first page. It distinguishes absent
  `sqlite_stat1` or `sqlite_sequence` from known empty and measured positive.
- Mutations inject provider SQL, a provider `SnapshotDraft` path, an engine
  branch in the capture host, and an optional target-specific Knowledge
  build dependency on the driver. Source gates refuse those paths. The
  source-only gate and 92 architecture, mutation and binding self-tests pass.
- The provider's bundled-file tests cover same-file acquire and retained
  reopen, wrong admitted owner, file replacement, strict query budgets,
  quiescence, external log separation, and zero/unknown evidence. The central
  library suites and generated-contract gates still have to run.
