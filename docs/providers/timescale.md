# TimescaleDB

[Engine parity](../parity.md)

Culprit detects TimescaleDB automatically through its PostgreSQL provider and queries the extension's public catalog views and size functions directly—keeping logical hypertables, compressed columnstore chunks, continuous aggregates and background jobs distinct from ordinary PostgreSQL heaps.

## Connecting

Choose **PostgreSQL** in Studio or on the CLI when connecting to self-hosted TimescaleDB or Tiger Cloud. Culprit detects the installed `timescaledb` extension and displays both the TimescaleDB and PostgreSQL versions.

```sh
# Self-hosted TimescaleDB or Tiger Cloud (TLS defaults to sslmode=verify-full)
culprit conn add metrics --env prod --url 'postgres://culprit_reader@tsdb.example.com:5432/metrics'

# Through an SSH jump host
culprit conn add metrics-priv --env prod --ssh bastion@10.0.1.5 --url 'postgres://culprit_reader@10.0.3.20:5432/metrics'
```

Connection store credentials, OS keychain secrets, SSH jump hosts (`--ssh`), IDE connection imports (`culprit conn import`), live sessions, `EXPLAIN` and saved-scan comparisons work identically to the [PostgreSQL provider](postgres.md).

## Permissions and setup

Grant PostgreSQL's read-only statistics role plus `USAGE` / `SELECT` on TimescaleDB's public informational views and size functions:

```sql
CREATE ROLE culprit_reader WITH LOGIN PASSWORD '<strong-password>';
GRANT CONNECT ON DATABASE metrics TO culprit_reader;
GRANT pg_read_all_stats TO culprit_reader;

-- Inside the target database (if workload history or virtual index testing is needed):
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE EXTENSION IF NOT EXISTS hypopg;
```

- **Non-intrusive discovery**: Culprit inspects the existing `timescaledb` extension and its schema; if a view or size function is restricted, only that TimescaleDB capability is marked unavailable with a clear note. Culprit never installs extensions, alters compression/retention policies, or triggers background jobs.
- **Sequences and column statistics**: PostgreSQL hides them without an error from a login that may not read the sequence or the table. Culprit says so and names the right. The [PostgreSQL guide](postgres.md#permissions-and-setup) has the two optional grants for that.
- **Which runs are kept**: TimescaleDB always keeps the failed runs of a job, but the successful ones only if `timescaledb.enable_job_execution_logging` is on, and [it is off by default](https://github.com/timescale/timescaledb/blob/2.31.0/src/guc.c).
- **Job history visibility**: TimescaleDB shows the runs of a job only to members of the role that owns the job or the database, and [leaves them out without an error](https://github.com/timescale/timescaledb/blob/2.31.0/sql/views.sql) for everybody else. `pg_monitor` and `pg_read_all_stats` don't change that. Culprit then says that runs are hidden and names what is missing. It still opens an incident when a job fails, because the list of the jobs has the last run of each of them.
- **Optional membership**: To see every run and the error code of a failed one, make the login a member of the role that owns the jobs, or of the owner of the database. On PostgreSQL 16 and later the membership can come without any other right of that role. On older releases the login gets all rights of the role with it, so leave it out if it mustn't have them.

  ```sql
  -- PostgreSQL 16 and later: only a member, without the rights of the role
  GRANT job_owner TO culprit_reader WITH INHERIT FALSE;
  GRANT job_owner TO culprit_reader WITH SET FALSE;
  ```

  ```sql
  -- PostgreSQL 15 and older: a member with all rights of the role
  GRANT job_owner TO culprit_reader;
  ```

## Workload and plans

Statement counters, query fingerprints, saved-scan deltas, virtual index testing (`hypopg`) and JSON/CSV server-log diagnostics use the [PostgreSQL workload sources](postgres.md#workload-and-plans). Counter windows reflect `pg_stat_statements` history—never an interval guessed from chunk creation dates.

- **Chunk-to-hypertable plan attribution**: During `EXPLAIN` and plan analysis, Culprit resolves physical `_timescaledb_internal` chunk scans back to their owning logical hypertable so findings and index candidates point to the table engineers actually maintain.
- **Safe unknowns**: If an internal chunk cannot be mapped to a readable hypertable catalog entry, Culprit withholds generated DDL rather than emitting an index script against an internal chunk table.

## Live activity and waits

Live sessions, lock-wait graphs, 1 Hz session wait sampling, progress views and non-production cancel/terminate actions use the [PostgreSQL live sources](postgres.md#live-activity-and-waits). Deadlock counts come from `pg_stat_database`, and full deadlock graphs can be decoded offline from PostgreSQL JSON/CSV logs via `culprit logs`.

### Background jobs

The collector reads the background jobs and the continuous aggregates every five minutes. A failed job and a [missed deadline](#monitor-a-materialization-deadline) open an incident. To see them once, ask for them during a scan (`culprit scan metrics --collect-native-failures`) or a targeted capture (`culprit collect once metrics --collection jobs`):

| View / catalog | Captured facts and bounds |
|---|---|
| `timescaledb_information.jobs` & `job_stats` | Schedules, current state, total runs and exact failure counters (up to 256 jobs, first the ones whose last run failed) |
| `job_history` & `job_errors` | Outcomes and error codes of the last 24 hours when installed on the server version (up to 256 runs: first the last failure of each job, then the other failures, then the newest runs) |
| `continuous_aggregates` | View/source/materialization names, query mode, compression and granular-refresh flags (up to 64 rows; [catalog reference](https://www.tigerdata.com/docs/reference/timescaledb/informational-views/continuous_aggregates)) |

- **Strict read budget**: Each of the three lists has places of its own, so a long one never takes those of another. If a list is longer, the answer says how many rows it has. Each statement may take 1 second and the whole read 5 seconds. Older versions of TimescaleDB have no index on the time of a run, so Culprit looks only through the newest 100,000 runs, and doesn't ask for them if the login may see none. The sequence `_timescaledb_internal.bgw_job_stat_history_id_seq` says where the newest one is, and every login may read it unless somebody has taken that away. Without it the server has to look at every run that it keeps, which can take too long if there are hundreds of thousands, and then the answer says so. Culprit probes column availability before querying and never reads view SQL definitions, watermark functions or user rows.
- **Offline inspection**: View captured job health in Studio under **Health**, on the CLI via `--analysis jobs`, or through MCP's `waits` summary. Configuration flags describe current catalog settings—not refresh lag or worker ownership.

When the role can read the extension’s materialization catalogs, Health also shows the stored boundary for views on an untransformed `timestamptz` time axis. For each selected view, a bounded index lookup can return one finite historical range that TimescaleDB marked for refresh. The boundary is exclusive. Its age alone cannot establish stale results. Integer clocks, custom partition functions, unbounded invalidations and missing permissions leave the corresponding evidence unavailable.

A failed refresh policy links the range for its current, schema-qualified view when the same capture contains both original records. Studio and warehouse replay show the catalog observation time separately from the failed run.

### Monitor a materialization deadline

Set the PostgreSQL connection option `culprit_aggregate_freshness` to a JSON list of schema-qualified materialized-only views. This example requires the hourly readings rollup to cover time through at least two hours before the database observation.

```json
[{"schema":"public","view":"hourly_readings","max_lag_minutes":120}]
```

Pass it as a URL-encoded query parameter when saving the connection.

```sh
culprit conn add metrics --url 'postgres://reader@timescale.example.com/metrics?culprit_aggregate_freshness=%5B%7B%22schema%22%3A%22public%22%2C%22view%22%3A%22hourly_readings%22%2C%22max_lag_minutes%22%3A120%7D%5D'
```

The collector checks the deadline each time it reads the jobs. Each missed deadline opens an incident with the measured boundary and the database observation time. A later capture can verify recovery for the same view, materialization ID, extension installation, PostgreSQL process and configured deadline. Health shows the objective with the job evidence. Real-time views, missing watermarks and unsupported time axes leave the deadline unevaluated. Historical buckets can still have outstanding changes below a current watermark. [TimescaleDB watermark semantics](https://www.tigerdata.com/docs/build/tips-and-tricks/troubleshoot-continuous-aggregates)

## Schema and indexes

Culprit queries `timescaledb_information.hypertables`, `dimensions` and `chunks`, together with `approximate_row_count()`, `hypertable_detailed_size()`, `chunks_detailed_size()` and `hypertable_index_size()` in the extension's schema:

- **Unified logical hypertable view**: Studio's **Schema** browser lists each hypertable once, aggregating estimated rows and storage across all rowstore and compressed columnstore chunks. Expand **Managed chunks** to inspect per-chunk sizes, row estimates and compression state (paginated 20 chunks at a time).
- **Hypertable-aware index DDL & `lint-sql`**: PostgreSQL rejects `CREATE INDEX CONCURRENTLY` on hypertables. Both the index advisor and `culprit lint-sql` emit `CREATE INDEX ... ON hypertable (...) WITH (timescaledb.transaction_per_chunk)` for non-unique hypertable indexes while keeping `CONCURRENTLY` for ordinary tables, and verify that unique indexes include all partitioning dimensions. Note that [per-chunk index builds](https://github.com/timescale/Tiger-Data-Docs/blob/main/src/content/docs/reference/timescaledb/hypertables/create_index.mdx) still lock the active chunk being built.

## Limits and evidence

- **No false "unused index" claims on hypertables**: Parent hypertable entries in `pg_stat_user_tables` and `pg_stat_user_indexes` stay at zero because reads/writes hit child chunks. Culprit marks logical hypertable scan/usage counters unknown instead of flagging parent indexes as unused or grading empty parent heaps for bloat.
- **Internal schemas excluded**: `_timescaledb_*` backing tables, compressed chunk relations and continuous-aggregate materialization tables are excluded from standalone schema/maintenance findings.
- **Graceful partial coverage**: If `timescaledb_information.hypertables` is unreadable, Culprit withholds table/index storage grades and suppresses `CONCURRENTLY` DDL on unresolved relations rather than treating hypertables as empty heaps.
- **DDL export & background collector**: Studio's DDL tab notes that recreating a hypertable requires `create_hypertable()` and policy exports rather than plain `CREATE TABLE`. Background `culprit collect` shares PostgreSQL's bounded wire reader for native relation metrics (without aggregating logical hypertable sizes in background polls); see [collector source coverage](../collector.md#other-provider-source-coverage) and the shared [evidence rules](coverage.md).

## Verification

Verified against **TimescaleDB 2.31.0** on **PostgreSQL 17.11** using `public.sensor_readings` (**120,000 rows across 14 chunks, 7 compressed**) alongside ordinary heap tables (`fixtures/timescale-demo.report.json`). Reproduce the database workload and background-job test cases locally:

- Disposable database & compression fixture: [`dev/timescale/README.md`](../../dev/timescale/README.md)
- Retained job-failure & permission test cases: [`dev/timescale/jobs.md`](../../dev/timescale/jobs.md)
- Extension reader implementation: [`culprit-postgres-knowledge/src/timescale.rs`](../../crates/engines/postgres/knowledge/src/timescale.rs)
- Live fixture screenshots: [TimescaleDB dashboard](../screenshots/timescale-dashboard.png) · [Hypertable with rowstore and compressed chunks](../screenshots/timescale-hypertable.png)
