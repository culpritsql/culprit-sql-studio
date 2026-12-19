# culprit-mysql-provider

## Purpose

Read MySQL and MariaDB diagnostics and native plans for Culprit.

## Responsibilities

- Collect catalogs, Performance Schema observations, available native statement history and live activity.
- Handle MySQL and MariaDB differences in plans, instrumentation, locks and timeouts.
- Reuse native layouts and decoders across scans and optional telemetry captures.
- Account for native query phases and retain cancellation ownership until responses settle.

## How it fits

Workspace supplies resolved connection settings and credentials. It binds settled provider observations to Core.
Each read records native feature and permission gaps. Availability and production cost depend on the server.

## Main entry points

- [`MysqlProvider`](src/lib.rs): native acquisition and sessions.
- [Workspace registration](../../../culprit-workspace/src/registry/mysql.rs) declares and selects the installed telemetry routes.
- [Portable plan parser](../portable/src/plan/mod.rs) interprets MySQL and MariaDB plans.
- [`read`](src/read.rs): bounded native reads, accounting and response retirement.
- [`sources`](src/sources.rs): native sources and their permissions.

## Standard Settings collection

Standard Settings admission covers MySQL 8.4 and MariaDB 11.8 in a writable native role. The same snapshot reader
uses a bounded `SHOW GLOBAL VARIABLES` allowlist and verifies actual product/version, member/process, database and
role on its held connection. Its normal path charges 18 dispatches including setup; stricter caller limits and
awaited cancellation/close still apply. Other versions and read-only roles do not inherit this admission.

The scan and retained engine share one checked conversion and `ConfigCheck`; automatic findings use the canonical
Gold/archive path. Values retain server scope, explicit units and catalog-default provenance. Unknown values are
not zero/default, and a completed read does not prove application-session configuration. Settings acquisition with
Performance Schema disabled does not enable instrumentation or qualify other sources. Counter-only analysis keeps
missing SQL-definition, application-origin, population and denominator limitations rather than a healthy verdict.

Source credentials are independent of warehouse and recovery credentials. See the
[collector's admission and budgets](../../../../docs/collector.md#configure-and-validate),
[MySQL setup](../../../../docs/providers/mysql.md) and [MariaDB setup](../../../../docs/providers/mariadb.md).
