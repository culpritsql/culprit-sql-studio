# PostgreSQL

[Engine parity](../parity.md)

Culprit inspects self-hosted PostgreSQL, Amazon RDS, Amazon Aurora PostgreSQL, Azure Database for PostgreSQL Flexible Server and Google Cloud SQL using read-only catalog and statistics views. Cumulative workload history comes from `pg_stat_statements` paired with Culprit's saved scans for clean time-window deltas.


When three adjacent, complete statement-counter captures share the same database, member, process and entry lifetime,
archive analysis can compare two intervals of up to one hour each. It reports the per-call change in temporary blocks
written or requested parallel workers that failed to launch alongside the measured latency change. Each comparison
keeps the three counter receipts and the query definition. The comparison applies to the query family across those
intervals. Individual runs can have different plans, parameter values and wait times.

## Connecting

Select **PostgreSQL** in Studio or supply a `postgres://` URL, `libpq` key-value string or JDBC URL on the CLI. Existing connections from DBeaver, DataGrip, pgAdmin or VS Code can be imported with `culprit conn import`.

```sh
# Standard connection (remote TLS defaults to sslmode=verify-full)
culprit conn add shop --env prod --url 'postgres://culprit_reader@db.example.com:5432/shop'

# Amazon RDS / Aurora PostgreSQL with short-lived AWS IAM auth token
culprit conn add shop-rds --env prod --auth aws-iam --url 'postgres://culprit_reader@shop.cluster-xyz.us-east-1.rds.amazonaws.com:5432/shop'

# Azure Database for PostgreSQL with Microsoft Entra ID
culprit conn add shop-az --env prod --auth entra --url 'postgres://culprit_reader@shop.postgres.database.azure.com:5432/shop'

# Through an SSH jump host
culprit conn add shop-priv --env prod --ssh ubuntu@bastion.example.com --url 'postgres://culprit_reader@10.0.4.12:5432/shop'
```

- **TLS & credentials**: Passwords stay in the OS keychain; AWS IAM (`--auth aws-iam`) and Microsoft Entra ID (`--auth entra`) mint short-lived tokens per session. Managed cloud posture (RDS parameters, CloudWatch metrics, unencrypted session checks via `pg_stat_ssl`) enriches health views when cloud access is configured.
- **Engine routing**: [TimescaleDB](timescale.md) uses this provider and is detected automatically when the `timescaledb` extension is installed. [YugabyteDB](yugabyte.md) uses its own dedicated provider (`--engine yugabyte`); connecting to YugabyteDB with the PostgreSQL provider stops cleanly before calling heap storage APIs.

When the installed `pg_stat_statements` view exposes both parallel-worker columns, the workload scan records the workers a statement requested and launched. A shortfall appears on the statement's finding. In the archive, compatible counter snapshots and the matching statement definition can localize that shortfall to an interval. These are statement totals. Individual execution delays and the reason other workers were unavailable require separate evidence. [PostgreSQL statement statistics](https://www.postgresql.org/docs/current/pgstatstatements.html)


## Permissions and setup

Grant PostgreSQL's built-in `pg_read_all_stats` role (or `pg_monitor`) so Culprit can read query texts across roles and inspect session/storage statistics without superuser access:

```sql
CREATE ROLE culprit_reader WITH LOGIN PASSWORD '<strong-password>';
GRANT CONNECT ON DATABASE shop TO culprit_reader;
GRANT pg_read_all_stats TO culprit_reader;

-- Optional, for each schema: which sequences are nearly used up, and how much of each table is empty space
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO culprit_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO culprit_reader;

-- Optional, for PostgreSQL 13 and 14: what the server uses its shared memory for
GRANT SELECT ON pg_catalog.pg_shmem_allocations TO culprit_reader;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_get_shmem_allocations() TO culprit_reader;

-- Run inside the target database for workload history and zero-cost virtual index testing:
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE EXTENSION IF NOT EXISTS hypopg;
```

- **What a login without these rights doesn't see**: PostgreSQL shows the value of a sequence only to a login that may read the sequence, and the column statistics of a table only to one that may read the table and all its rows. It raises no error for the others. Culprit asks once for each connection whether the login sees everything. If it doesn't, the report says so and names the right. With `SELECT` on a table the login can also read its rows, so leave out that grant if it mustn't. `BYPASSRLS` is needed only for tables with row policies. Both grants cover the objects that exist now, and `ALTER DEFAULT PRIVILEGES` covers later ones.
- **Shared memory before PostgreSQL 15**: `pg_read_all_stats` includes the list of shared-memory allocations only since version 15. Before that, only a superuser sees it, so the login needs these two grants in the database that Culprit connects to. Without them only this list is missing, and the report names both.
- **Recommended server settings**: Enable `track_io_timing = on` (data-file and temp I/O timings) and `pg_stat_statements.track_planning = on` (planner overhead) when permitted. On managed services such as RDS where `ALTER SYSTEM` is unavailable, Culprit emits safe database-scoped tuning advice (`ALTER DATABASE shop SET ...`) where applicable.
- **Privilege-safe `EXPLAIN`**: Planning a query in PostgreSQL can invoke immutable/inlined SQL or PL/pgSQL functions. Culprit refuses elevated generic planning when untrusted roles' reachable functions could execute with the monitoring role's privileges, and always wraps plan checks in read-only transactions that roll back.

## Workload and plans

| Capability | PostgreSQL source and behavior |
|---|---|
| Statement statistics | Cumulative `pg_stat_statements` calls, total/min/max/mean/stddev time, rows, shared/local/temp blocks, I/O timings, WAL bytes, planning and JIT counters |
| Period comparison | Computes exact deltas between Culprit's saved scans (`culprit changes`) after verifying matching database identity and `pg_stat_statements_info.stats_reset` |
| Automatic plan capture | Safe generic plans via `EXPLAIN (GENERIC_PLAN)` on PostgreSQL 16+ or prepared-statement generic plans on PostgreSQL 12–15 |
| Measured plans | `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` run on explicit user request inside a rolled-back read-only transaction |
| Virtual indexes (`hypopg`) | Tests candidate indexes in backend memory (`culprit explain shop --sql '...' --with-index 'CREATE INDEX ON orders (customer_id)'`) without touching disk or locking tables |
| Plan import | Renders JSON and text `EXPLAIN` plans (including `psql` output) in Studio, CLI and [explain.culpritsql.com](https://explain.culpritsql.com) |
| Statement families | Groups normalized queries that differ only by `IN (...)` or `VALUES (...)` list lengths |

Temporary file block reads/writes (`temp_blks_read`, `temp_blks_written`) and `temp_blk_read_time` / `temp_blk_write_time` are projected in the primary statement read with their exact block size—never extrapolated into guessed disk throughput or `work_mem` formulas without actual plan spill evidence.

## Live activity and waits

Live combines `pg_stat_activity`, `pg_blocking_pids()`, lock catalogs and `pg_stat_progress_*` (`vacuum`, `analyze`, `create_index`, `cluster`, `copy`, `basebackup`) to display active queries, idle-in-transaction blockers, live wait-event sampling (1 Hz over active sessions) and operation progress.

- **Blocking & lock closure**: Focused blocking analysis verifies PostgreSQL's system identifier, server address/port, PID, `backend_start`, `xact_start` and query token before and after capturing bounded lock wait chains.
- **Prepared transactions**: `pg_blocking_pids()` returns 0 for every transaction that was prepared for a two-phase commit. If somebody waits for one, the poll, Live and the blocking question look up the lock that the session waits for in `pg_locks` and get the name from `pg_prepared_xacts`. The answer shows the transaction ID, the name, and the `COMMIT PREPARED` and `ROLLBACK PREPARED` commands. It names nobody if several transactions fit, and says so if the transaction had ended or the server didn't answer. PostgreSQL 13 and older don't say since when a session waits for a lock. If one look didn't get the name there and another one did, the answer lists both and says that they can be the same transaction. If nobody waits for a prepared transaction, nothing is asked.
- **Which statement took the lock**: PostgreSQL keeps no list of the statements of a transaction. But it takes `xact_start` and `query_start` from one reading of its clock if a query opens its own transaction. If both are the same, nothing else ran in the transaction before, so the query that the session runs or ran last took the lock, and Culprit calls it responsible. If the query has several statements, or its text is cut or withheld, the answer says that one of them did it. If the transaction is older, for example after `BEGIN`, the statement is only a possible one. Drivers that send a statement in several messages give the transaction an earlier start too. Nothing is concluded for `pg_advisory_lock()`, which a session can keep from an earlier transaction. The query can take the lock through something that it runs or uses. So the answer says so if the query only calls a function or a procedure or is a `DO` block, and also if its text doesn't name the locked table, for example because of a trigger or a foreign key. Which inner statement it was isn't known.
- **Session actions**: Outside `prod` connections, Studio exposes both `pg_cancel_backend` (cancel current query) and `pg_terminate_backend` (close connection).
- **Deadlock history & structured logs**: `pg_stat_database.deadlocks` tracks cumulative count; full participant lock graphs and SQLSTATE failures are decoded offline from PostgreSQL JSON (`jsonlog`) or CSV (`csvlog`) server logs without needing database credentials or `pg_read_file`: The collector reads the counter with its operational counters and reports it as `deadlocks:counter`; that finding names no statement and points to the log.

```sh
# Offline analysis of PostgreSQL 15+ jsonlog or PostgreSQL 14+ 26-column csvlog (use csv13 for PG 13)
culprit logs ./postgresql.jsonl --input-format json --json
culprit logs ./postgresql.csv --input-format csv
```

`culprit logs` classifies SQLSTATE conditions (`40P01` deadlocks with reconstructed participant lock edges, `53200` OOM, `57014` query canceled, `25P04` idle-in-transaction timeout, lock/connection exhaustion), redacts SQL literals, omits free-form detail text, and caps single-pass reads at 1 MiB / 1,024 records by default.

The collector can follow such a log by itself, from a folder that it can open or [through its connection](../collector.md#the-log-through-the-connection). The connection needs `pg_monitor` and a small function that the guide creates. Nobody has measured that read yet, so no schedule starts it by itself.

A scheduled cleanup capture can identify the backend, prepared transaction or replication slot holding the oldest data or catalog XID. The journal keeps tied holders and links each to its original observation. A session or prepared transaction must be at least 30 minutes old. A slot must protect an XID at least one million transactions behind. This attribution requires a complete primary capture with comparable native XID ages. The incident reuses the cleanup rows already collected.

## Schema and indexes

Catalog and statistics readers inspect tables, partitions, columns, constraints, extended statistics, index definitions, `pg_stat_user_tables`, `pg_stat_user_indexes`, `pg_statio_user_*`, PostgreSQL 16+ `pg_stat_io`, and PostgreSQL 17+ `pg_stat_checkpointer`.

- **PostgreSQL-native index advice**: Candidate indexes come from plan filter/join/sort operators, unindexed foreign keys and sequential-scan evidence—validated in milliseconds when `hypopg` is installed. DDL uses `CREATE INDEX CONCURRENTLY` and `DROP INDEX CONCURRENTLY` on ordinary tables, and distinguishes invalid (`!indisvalid`) remnants from active or disabled indexes.
- **Storage, vacuum & wraparound health**: Evaluates dead-tuple bloat, autovacuum lag and per-table freeze/MultiXact age (`relfrozenxid`, `relminmxid`), with the day on which the IDs run out if their age goes on growing as in the last days, HOT update ratios blocked by indexed columns, sequence exhaustion (`pg_sequences`), replication slot `xmin` / `catalog_xmin` retention, WAL archiver failures (`pg_stat_archiver`), standby recovery conflicts and PostgreSQL 15+ logical subscription errors.
- **Who writes to a subscription's tables**: If a subscription of PostgreSQL 18 or later stops at a row that is there already, the collector's incident asks which sessions and which other subscriptions write to the same tables, and names them with login, application, host and statement. The row itself comes from a transaction that has ended, and PostgreSQL doesn't keep whose it was. The question never reads how a subscription connects.
- **Offline SQL migration linting**: `culprit lint-sql migrations/ --format sarif` catches non-concurrent index builds, volatile column defaults, missing `lock_timeout` guards, unvalidated `ADD CONSTRAINT` table scans and unsafe type rewrites before deployment.

## Limits and evidence

### Connection safety and wire bounds

A normal PostgreSQL scan opens up to four sessions at once. The primary session probes the server and reads the workload, including its plans. Catalog data, server statistics and memory can each use a separate session in parallel. The scan waits for those groups to finish before reading job history. All groups share one 60-second deadline and an allowance of 512 queries, including session setup.

| Operation | Session and result limits |
|---|---|
| Normal scan | Read-only sessions use a catalog search path, a 2-second lock timeout and a 20-second statement timeout. A standard result retains up to 10,000 rows and 8 MiB of data. |
| Interactive observation | The interactive session uses a 10-second statement timeout. |
| Background telemetry | Each capture uses its recipe’s query, byte and time limits. It disables parallel workers for its session. |
| Cancellation | The driver retires an interrupted session. The server's own answer proves that the statement has ended: its error, or `ReadyForQuery` after the rows. Without one, shutdown is unconfirmed, which blocks subsequent background polls. |

### Background telemetry (`culprit collect`)

The fleet collector exports **24 `postgres.*` telemetry recipes** to Azure Data Explorer (ADX) or ClickHouse—covering statement counters (polled separately from redacted SQL text), bounded catalog fingerprints, table/index/I/O stats, persistent blocking activity and instance posture without running `EXPLAIN` or reading user table rows. See [PostgreSQL collector coverage](../collector.md#postgresql-source-coverage).

 PostgreSQL heap/buffer rules never carry over to engines that merely speak the PostgreSQL wire protocol. Cumulative counters are never treated as reset on simple postmaster restart unless `stats_reset` changed, per-day rates require dated history, and unused-index verdicts require at least 7 days of counters, without a break in a scan and added up over their resets in a collector. See the shared [evidence rules](coverage.md).

## Verification

Exercised across **PostgreSQL 15–19** (including Amazon RDS and saved PostgreSQL 18.6 fixtures). Reproduce workload, bloat, wraparound, foreign-key and lock-contention scenarios locally with [`dev/postgres/README.md`](../../dev/postgres/README.md).

All declared PostgreSQL sources live in [`culprit-postgres/src/sources.rs`](../../crates/engines/postgres/provider/src/sources.rs). References: [PostgreSQL routine vacuuming & MultiXacts](https://www.postgresql.org/docs/18/routine-vacuuming.html), [`pg_sequences`](https://www.postgresql.org/docs/18/view-pg-sequences.html), and [JSON/CSV structured logging](https://www.postgresql.org/docs/18/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-JSONLOG).
