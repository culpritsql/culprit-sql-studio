# culprit-yugabyte-provider

## Purpose

Read YugabyteDB YSQL and DocDB diagnostics for Culprit.

## Responsibilities

- Collect native statement history, catalog facts, activity, waits and distributed storage observations.
- Preserve node identities and distinguish local observations from qualified cluster coverage.
- Parse YSQL plans with their DocDB and distributed execution facts.
- Expose implemented telemetry routes with bounded readers and explicit coverage gaps.

## How it fits

The provider returns native YSQL and DocDB observations and settles each PostgreSQL wire session.
Workspace installs the interactive and telemetry routes. Its YugabyteDB binding passes the settled facts
to Core for snapshot composition and paged delivery.

## Main entry points

- [`YugabyteProvider`](src/lib.rs): provider construction and operation dispatch.
- [Workspace recipes](../../../culprit-workspace/src/registry/yugabyte/recipes.rs) declare and open the installed telemetry routes.
- [Plan capture](../knowledge/src/plan_capture.rs) retains the native DocDB plan.
- [Knowledge reads](../knowledge/src/reads.rs) own source projections and decoders.
- [`sources`](../knowledge/src/scan_sources.rs): native sources and their permissions.

See [YugabyteDB setup](../../../../docs/providers/yugabyte.md) and the [architecture](../../../../docs/ARCHITECTURE.md).
