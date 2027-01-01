# MariaDB

[Engine parity](../parity.md)

Culprit detects MariaDB automatically over the MySQL wire protocol and switches to MariaDB-native execution plans (`ANALYZE FORMAT=JSON`), persistent column statistics, lock views, `IGNORED` index syntax, multi-source replication channels and Galera cluster telemetry—keeping every counter and version rule distinct from [MySQL](mysql.md).

## Connecting

Select **MySQL / MariaDB** in Studio or pass a `mysql://` URL on the CLI. Existing connections from DBeaver, DataGrip or VS Code can be imported via `culprit conn import`.

```sh
# Standard MariaDB connection (remote TLS verifies server identity by default)
culprit conn add shop --env prod --url 'mysql://culprit_reader@mariadb.example.com:3306/shop'

# Amazon RDS for MariaDB with short-lived AWS IAM token
culprit conn add shop-rds --env prod --auth aws-iam --url 'mysql://culprit_reader@shop.xyz.us-east-1.rds.amazonaws.com:3306/shop'

# Private MariaDB node through an SSH jump host
culprit conn add shop-priv --env prod --ssh ubuntu@bastion.example.com --url 'mysql://culprit_reader@10.0.6.14:3306/shop'
```

In JSON exports and SDK payloads, MariaDB uses `engine = "mysql"` while `server.product` / `latest_scan.product` identifies `"MariaDB"` and parsed plans carry `props.flavor = "MariaDB"`.

## Permissions and setup

Grant read-only monitoring privileges (`PROCESS`, `REPLICA MONITOR` / `BINLOG MONITOR` where applicable, and `SELECT` on monitoring catalogs):

```sql
CREATE USER 'culprit_reader'@'%' IDENTIFIED BY '<strong-password>';
GRANT PROCESS, REPLICA MONITOR ON *.* TO 'culprit_reader'@'%';
GRANT SELECT ON performance_schema.* TO 'culprit_reader'@'%';
GRANT SELECT ON mysql.slow_log TO 'culprit_reader'@'%';
GRANT SELECT ON `shop`.* TO 'culprit_reader'@'%';

-- Optional: when InnoDB last counted the rows of each table, and how many pages each index has
GRANT SELECT ON mysql.innodb_table_stats TO 'culprit_reader'@'%';
GRANT SELECT ON mysql.innodb_index_stats TO 'culprit_reader'@'%';

-- Optional: the triggers and the scheduled events of the schema
GRANT TRIGGER, EVENT ON `shop`.* TO 'culprit_reader'@'%';

-- Optional: the procedures and functions of the schema
GRANT SELECT ON mysql.proc TO 'culprit_reader'@'%';

-- Optional: what a delete or an update of a parent row does to the rows of a foreign key
GRANT SHOW VIEW ON `shop`.* TO 'culprit_reader'@'%';
```

`SELECT` on a schema doesn't show its triggers, events and procedures: the server leaves them out without an error. Culprit asks for the login's rights once for each connection. If one is missing, the report says that the list can be incomplete and names the right. `TRIGGER` and `EVENT` also let the login create and drop triggers and events, which Culprit never does. Leave out these two if nobody may have that right.

### Zero-restart workload setup when `performance_schema` is off

Many MariaDB installations ship with `performance_schema = OFF` (which requires a restart to enable). Instead of demanding a production restart, Culprit prioritizes MariaDB's dynamic table-based slow query log and `userstat` counters when nothing is currently recorded:

```sql
-- Dynamic, zero-restart workload & index-usage capture (review overhead before lowering long_query_time):
SET GLOBAL log_output = 'TABLE';
SET GLOBAL slow_query_log = ON;
SET GLOBAL userstat = ON;
```

Culprit presents these commands as guidance in `server.missing[]` and Studio—scans never execute `SET GLOBAL` themselves.

### What the collector needs to name a blocker

The collector's poll and its blocking investigation read `performance_schema`. MariaDB starts with it off, and with it on it doesn't record the current statements or the metadata locks. Set all three in the server's configuration:

```ini
[mariadb]
performance_schema = ON
performance_schema_consumer_events_statements_current = ON
performance_schema_instrument = 'wait/lock/metadata/sql/mdl=ON'
```

- Without `performance_schema` the poll and the blocking investigation are refused, and the reason names the setting.
- Without the current statements a request can't be told apart from the next one of the same session. The poll then starts no case, and the investigation names the switch.
- Without the metadata locks the investigation still names who holds a row. It can't name who keeps others from a whole table.

Culprit never switches any of them on by itself. The live view, a scan and an incident say what stays unknown without them, and what to put into the configuration. Without `performance_schema` they name all the lines at once, so that one restart is enough. The last two can also be switched on without a restart, and then the text has the statement for that. A lock that somebody took before stays invisible until it's released.

MySQL 8.0 and 8.4 start with all three on, and MySQL 5.7 without the last one.

## Workload and plans

| Capability | MariaDB source and behavior |
|---|---|
| Statement statistics | `performance_schema` digests (`workload.source = "performance_schema"`), or fingerprinted runs from `mysql.slow_log` (`workload.source = "slow query log"`) |
| Period comparison | Saved-scan deltas for digests, or native `slow_log` timestamps and `long_query_time` windowing (`"slow-log"`) |
| Estimated & measured plans | MariaDB `EXPLAIN FORMAT=JSON` and `ANALYZE FORMAT=JSON` (per-operator r_rows, r_loops, filtered %, r_total_time_ms and page reads inside a rolled-back read-only transaction) |
| Legacy JSON compatibility | Handles pre-11.0 MariaDB plans without native cost fields (using row estimates without conflating them with MySQL/PostgreSQL costs) and repeated `table` members alongside `nested_loop` arrays |
| Plan import & replay | Imports MariaDB `EXPLAIN` / `ANALYZE` JSON in Studio, CLI (`explain --query-id`), MCP `query_plan` and [explain.culpritsql.com](https://explain.culpritsql.com) |
| Runtime spread | Digest min/avg/max, or exact percentiles and histograms computed directly from retained `mysql.slow_log` runs |

`mysql.slow_log` has each run by the clock of the session that ran it. Culprit converts it by the server's `time_zone`, so a run of a session that chose another zone is off by the difference.

In the hour that repeats when clocks go back, a local time of the server doesn't name one moment. The age of a transaction that began in that hour is unknown, and a run in the slow log can be off by an hour.

On a server with `lower_case_table_names = 2`, MariaDB counts a statement once for each way in which clients write the name of the database (`Shop`, `shop`, `SHOP`). No counter then has the whole number, so Culprit shows none and says why. The slow query log, sessions, locks and the counters of tables aren't affected.

## Live activity and waits

Live combines `information_schema.PROCESSLIST` (including MariaDB's sub-second `TIME_MS` precision and `STAGE` / `MAX_STAGE` progress for `ALTER TABLE` and `LOAD DATA`), `INNODB_TRX`, `INNODB_LOCK_WAITS` and `INNODB_LOCKS`.

The collector's poll reads `INNODB_TRX` as well, because the process list calls a session that waits for a row "updating". Without `PROCESS` the server refuses that list: the poll goes on, but it can't tell who waits for a row or who has a transaction open, and says so.

Culprit asks `SHOW GRANTS` once per connection what its login may do. Rights that a role gives count if the role is active, and a new connection starts with the default role of its login. So after `GRANT monitoring TO 'culprit_reader'@'%'`, also run `SET DEFAULT ROLE monitoring FOR 'culprit_reader'@'%'`. If the server doesn't answer, Culprit says that nobody knows whether it sees all sessions.

- **Read-only transaction ID guard**: MariaDB 10.x assigns `trx_id = 0` to transactions that have not yet modified rows; Culprit matches waiting sessions through their requested lock descriptors rather than falsely linking unrelated `trx_id = 0` sessions.
- **Running query plans (`SHOW ANALYZE`)**: On MariaDB **10.9+**, Live can inspect an executing statement's live plan via `SHOW ANALYZE FORMAT=JSON <id>`. Outside `prod` connections, `KILL QUERY` and `KILL` are available.
- **Scheduled events (`mysql.jobs`)**: On MariaDB releases exposing `server_uid`, `--collect-native-failures` and `--collection jobs` capture up to 128 `information_schema.EVENTS` schedules without reading event bodies.

## Schema and indexes

Catalog views supply tables, columns, foreign keys, auto-increment bounds, indexes and MariaDB engine-independent persistent statistics (`mysql.column_stats` / `ANALYZE TABLE ... PERSISTENT FOR COLUMNS (...)`).

- **MariaDB 10.6+ `IGNORED` indexes**: When the index-usage history of every server establishes an eligible unused index, Culprit emits MariaDB's native `ALTER TABLE ... ALTER INDEX ... IGNORED` (reversible via `NOT IGNORED`)—never MySQL's `INVISIBLE` syntax. Note that `userstat`'s `INDEX_STATISTICS` table records no enable/reset timestamp, so Culprit never claims a 7-day unused verdict from `userstat` alone without dated scan baselines.
- **Online DDL & `lint-sql`**: `culprit lint-sql migrations/ --format sarif` validates MariaDB migrations for `ALGORITHM=INPLACE, LOCK=NONE` compatibility, unindexed foreign keys and unsafe column rewrites.

## Limits and evidence

### Background telemetry and operational scope

Background `culprit collect` shares the owned MySQL-family wire reader with MariaDB-specific timeout, lock and multi-source [`SHOW ALL SLAVES / REPLICAS STATUS`](https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/show/show-replica-status) layouts. Server-wide counters (InnoDB redo waits, metadata-lock queues, replication channels) retain their instance scope rather than being attributed to a single database; see [collector source coverage](../collector.md#other-provider-source-coverage) and [evidence rules](coverage.md).

### Galera cluster observations (`mariadb.galera`)

Ordinary scans capture a lightweight 5-variable Galera readiness and flow-control summary (`wsrep_*`), treating `Donor/Desynced` state as operational context rather than an automatic outage. On MariaDB nodes with a native `server_uid`, the collector reads more once a minute with its recipe `mariadb.galera`:

| `wsrep` metric group | Captured meaning and boundaries |
|---|---|
| Queue depths | Current receive/send write-set queues waiting to apply or transmit at capture time |
| Cumulative totals | Certification failures, local applier aborts, transaction replays, local commits and flow-control paused nanoseconds (kept with unknown reset epoch) |
| Flow-control fraction | `wsrep_flow_control_paused` covers the interval since the last `FLUSH STATUS` (Culprit never runs `FLUSH STATUS` and excludes read-relative min/max/avg variables) |
| Safety ceiling | Shared-instance scope; capped at 17 SQL statements total (including 3-point context verification), 18 allowlisted variables (`<= 32 KiB`), 1s statement timeout and 5s total budget ([Galera status reference](https://mariadb.com/docs/galera-cluster/reference/galera-cluster-status-variables)) |

Two complete captures of the same synced member can explain writes rejected during certification and local transactions aborted by the applier. One transaction can contribute to both counts, so the incident shows them separately. Flow control has its own incident when the node records at least one new second paused and the increase covers at least 20% of the interval between the earliest and latest capture times. Both readings carry the member identity and original timestamps. Each member also counts how often it asked for a pause. So the incident of the member that asked names it, and that of any other says that it wasn't the one.

### Thread-pool admission

On a server that uses the thread pool of MariaDB for Unix, the collector reads its groups once a minute with its recipe `mariadb.thread-pool`. A stalled worker and waiting requests in the same group open an incident. Later captures show whether it persists. The incident is over when a complete capture no longer has the group, because then its queue is empty and its stall flag is cleared. The original records include active workers, standby workers and queue length. MariaDB doesn't show which requests wait in the queue.

If a group stands still, the read also asks who has its threads: `information_schema.PROCESSLIST` has the sessions, and what is left of a session's ID divided by `thread_pool_size` is the number of its group. The incident names up to three sessions for each of the 16 groups with the longest queues, those that have run their statement the longest, with login, application, host and masked SQL. The names of the applications need `performance_schema`; without it the rest is still there. If this question fails, the incident opens all the same and says why the sessions are missing.

The profile keeps only groups with waiting requests or a stalled worker, up to 512 of them. Those that stand still while requests wait come first. If more than 512 groups are in trouble at once, the capture says that it's incomplete, and an incident whose group is missing says that its end can't be seen. Unavailable instrumentation or a saturated listener can leave a coverage gap. This read uses the collector's existing connection settings.

## Verification

Verified across **MariaDB 10.5.29, 10.6.28, 10.11, 11.8 and 12.3**—exercising `performance_schema` on and off, `mysql.slow_log` + `userstat` fallback, `ANALYZE FORMAT=JSON` plans, `IGNORED` indexes, blocking chains, InnoDB deadlocks and `SHOW ANALYZE` live progress.

- Reproducible Docker fixture: [`dev/mysql/README.md`](../../dev/mysql/README.md)
- Declared MySQL/MariaDB sources: [`culprit-mysql/src/sources.rs`](../../crates/engines/mysql/provider/src/sources.rs)
