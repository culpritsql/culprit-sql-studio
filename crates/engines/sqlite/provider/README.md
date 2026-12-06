# culprit-sqlite-provider

## Purpose

Read a SQLite database file's schema, settings and plans for Culprit.

## Responsibilities

- Open existing files read-only and collect bounded native metadata and size observations.
- Parse `EXPLAIN QUERY PLAN` output without presenting estimates as measured execution.
- Keep file identity checked through telemetry capture and connection close.
- Interrupt owned blocking work on cancellation; report unsupported sessions and statement counters explicitly.

## How it fits

`SqliteProvider` returns the file scan, selected rows, and estimated plan to the [SQLite Workspace binding](../../../culprit-workspace/src/registry/sqlite.rs). The binding composes the report input, registers recipes and pages the settled rows. SQLite Knowledge declares each read and interprets its native values.

## Main entry points

- [SqliteProvider](src/lib.rs) opens the configured file for each bounded operation.
- [CaptureReader](src/capture.rs) retains the file identity through the final paging check.
- [Plan acquisition](src/plan.rs) collects and parses native plan rows.
- [FileReader](src/read.rs) owns interruption and connection close.
- [Source declarations](src/sources.rs) list the supported native sources.

See [SQLite setup and limits](../../../../docs/providers/sqlite.md).
