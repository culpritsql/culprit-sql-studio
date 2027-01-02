# ClickHouse

[Engine parity](../parity.md)

Culprit inspects ClickHouse servers over read-only HTTP(S), scoping each connection to one node and one database. Workload families, exceptions and execution profiles come from `system.query_log`, live requests come from `system.processes`, physical query steps come from `EXPLAIN PLAN json=1`, and MergeTree operational diagnostics cover parts, merges, mutations, replication queues, distributed send queues and asynchronous inserts.

## Connecting

Select **ClickHouse** in Culprit SQL Studio or register a `clickhouse://` HTTP(S) endpoint on the CLI:

```sh
# Production HTTPS endpoint (port 8443, TLS certificate & hostname verification enabled by default)
culprit conn add analytics --env prod --url 'clickhouse://culprit_reader@ch.example.com:8443/analytics' --password-env CULPRIT_SOURCE_PASSWORD
culprit scan analytics

# Local plaintext fixture over HTTP (explicit port + ?sslmode=disable)
culprit conn add ch-local --env dev --url 'clickhouse://culprit_reader@127.0.0.1:8123/analytics?sslmode=disable'
```

| Capability | ClickHouse provider behavior |
|---|---|
| Transport & TLS | Speaks ClickHouse's HTTP(S) interface (`8443` default, `sslmode=verify-full` with optional `sslrootcert`); native TCP ports `9000` / `9440` use a different wire protocol and are not used. An older server such as 23.8 takes a request on its port for PostgreSQL clients (`9005`) and never answers, so Culprit can't know whether the statement runs and blocks the connection; enter the HTTP port instead, `8443` with TLS or `8123` without |
| Node & database scope | Each connection inspects **one node and one database**; for predictable replica coverage behind a load balancer, save a connection per node or use a session-affine endpoint |
| Authentication | Dedicated password (stored in OS keychain or `--password-env`) or explicitly configured passwordless reader; cloud IAM/Entra tokens and SSH jump-host forwarding (`--ssh`) are refused |
| Session safety | Sends read-only execution settings with every HTTP request, resource ceilings with its own reads and a time limit with yours, and maintains a dedicated HTTP session ID through final identity verification |

## Permissions and setup

Create a least-privilege ClickHouse reader and grant catalog visibility on the monitored database plus `SELECT` on the `system.*` tables you want Culprit to inspect:

```sql
-- The tables of the application. Without this right the server also leaves them out of its lists of parts and queues,
-- and gives no error. Every login may read system.databases, system.tables and system.columns.
GRANT SHOW TABLES, SHOW COLUMNS ON analytics.* TO culprit_reader;

-- Which queries ran
GRANT SELECT ON system.query_log TO culprit_reader;

-- Live requests. With this right, every read also knows for sure whether the server was started again.
GRANT SELECT ON system.processes TO culprit_reader;

-- MergeTree / cluster operational health
GRANT SELECT ON system.parts TO culprit_reader;
GRANT SELECT ON system.merge_tree_settings TO culprit_reader;
GRANT SELECT ON system.replicated_merge_tree_settings TO culprit_reader;
GRANT SELECT ON system.merges TO culprit_reader;
GRANT SELECT ON system.mutations TO culprit_reader;
GRANT SELECT ON system.replicas TO culprit_reader;
GRANT SELECT ON system.replication_queue TO culprit_reader;
GRANT SELECT ON system.distribution_queue TO culprit_reader;
GRANT SELECT ON system.asynchronous_insert_log TO culprit_reader;
GRANT SELECT ON system.asynchronous_metric_log TO culprit_reader;
GRANT SELECT ON system.metric_log TO culprit_reader;
GRANT SELECT ON system.disks TO culprit_reader;
GRANT SELECT ON system.part_log TO culprit_reader;
GRANT SELECT ON system.query_views_log TO culprit_reader;
GRANT SELECT ON system.query_metric_log TO culprit_reader;
```

- **Lists that can be incomplete**: Once for each report, Culprit asks ClickHouse with `CHECK GRANT` whether the login sees every table and column of the database. If it doesn't, the report says so and names the right. Before version 24.12 there is no such question, so Culprit reads the login's own grants there. If a right can come through a role, only an administrator knows it, and the report says that the answer isn't known.
- **Settings profile constraints**: Because Culprit attaches a read-only flag and a time limit to every HTTP query, and resource bounds (`max_rows_to_read`, `max_bytes_to_read`, `max_memory_usage`, `max_threads`) to its own reads, a restrictive ClickHouse settings profile that marks those settings `CONST` / `READONLY` can reject requests before touching `system.*`. So can one that allows less than 30 seconds for `max_execution_time`. The login's profile must not set `readonly` itself: Culprit sends `readonly=1` with every query, and ClickHouse lets a login that is already read-only change neither this nor a limit. Configure bounded exceptions in the reader's profile where needed; see [ClickHouse settings constraints](https://clickhouse.com/docs/operations/settings/constraints-on-settings).
- **Locked tables**: While a long query reads a `Memory` or `Log` table, a statement that changes the table has to wait, and every new read of the table waits behind that statement. A read of `system.columns` does so too. ClickHouse ends such a wait neither at `max_execution_time` nor with `KILL QUERY`.
  - From version 24.8.14 on, Culprit sends `lock_acquire_timeout` with each read. It gives up after half of its time limit and says that the table was locked.
  - On older versions, and if the login's profile fixes `lock_acquire_timeout` or caps it lower, the read of the columns can take longer than its limit: until the long query ends, or up to two minutes, ClickHouse's own limit for the wait. With a limit of 2 seconds we measured 5 seconds on 23.8, and 55 seconds on 26.11 without this setting. Culprit reads nothing else over this connection until ClickHouse says that the read has ended. It doesn't send the setting to these versions, because on 23.8 a read that gives up lets the waiting statement change the table while the long query still reads it.
- **Non-intrusive log reads**: Running `EXPLAIN PLAN` or read-only editor queries additionally requires `SELECT` on the referenced tables. Culprit reads whatever `system.query_log` and `system.part_log` rows have already flushed—it never enables logging or issues `SYSTEM FLUSH LOGS`.

## Workload and plans

| Capability | ClickHouse source and behavior |
|---|---|
| Statement workload | Groups completed initial requests in `system.query_log` by `normalized_query_hash` where the query's native `databases` list names the selected database and no other one |
| Statements that need much of an hour | The scheduled report also says what each query did in every full five minutes. The collector adds that up to [hours](../collector.md#clickhouse) and opens an incident if a query needs much more of one than before |
| Variation and network waits | The elapsed-time deviation covers the same terminal requests as the total. The network wait measures thread time sending results and is available only when every request recorded its profile. |
| Distributed queries | Counted once at the initiating node; `read_rows` counts ClickHouse rows read and elapsed duration can include remote shard work |
| Timelines & comparison | Time-bucketed execution and latency series plus two-period comparisons across logged initial requests |
| SQL sample redaction | Bounded SQL samples pass through Culprit's SQL literal redactor before export; oversized statements retain their exact counters with an explicit truncation note |
| Recorded execution plans | The connected query detail reads a native plan from `system.query_log.query_plan` when the original execution logged one. Operator rows and step times appear when the server recorded those measurements. |
| Estimated plans | `EXPLAIN PLAN json=1, indexes=1` shows the steps and index pruning ClickHouse expects for a readable query under the current schema and settings. The portable viewer also imports ClickHouse plan JSON. |

## Live activity and waits

Live queries `system.processes` for visible foreground initial requests whose current session database matches the connection—displaying native `query_id`, user, elapsed duration, rows read and current SQL text.

- **Database context boundary**: A process's current database reflects session state rather than every cross-database table a running query might read.
- **Table functions**: A query that loads with `s3()`, `url()` or another table function counts for the database whose tables it uses. One that reads nothing but a table function counts for none. That includes `remote()` and `cluster()` if only other servers answer, because the log then doesn't say whose tables they read.
- **Wait & progress model**: ClickHouse records query duration and resource/profile counters rather than relational lock-wait chains or an exclusive wait-category breakdown.
- **Session termination**: Outside `prod` connections, terminating an active request issues `KILL QUERY WHERE query_id = '...' SYNC;`.

## Schema and indexes

Schema inspection reads `system.databases`, `system.tables` and `system.columns` to report table engines (`MergeTree`, `ReplicatedMergeTree`, `Distributed`, etc.), row and on-disk byte totals, primary-key presence and typed column definitions.

- **MergeTree vs B-tree semantics**: MergeTree sorting keys (`ORDER BY` / sparse primary index) and data-skipping indexes operate on granules and parts rather than row-level B-tree pointers. Culprit never emits relational `CREATE INDEX` covering scripts or "unused index" drop verdicts against ClickHouse tables; instead, findings direct you to sorting keys, selected marks/parts and insert batching.

## Limits and evidence

| Source | What an investigator can establish |
|---|---|
| `system.query_log` | Recorded execution failures on the observed node—distinguishing memory limits, concurrency caps, timeouts, disk-space errors, Keeper errors and `TOO_MANY_PARTS` from benign cancellations. An incident about too many parts also names the statements that wrote to the table most often, with their user and client |
| `system.parts` & `system.merges` | Active part counts per partition and in-flight background merges to contextualize insert/merge write pressure |
| `system.parts`, `system.tables`, `system.merge_tree_settings` & `system.replicated_merge_tree_settings` | Tables with so many active parts in one partition that ClickHouse makes inserts wait (`parts_to_delay_insert`) or soon refuses them (`parts_to_throw_insert`), with the limits of the table itself. With saved days before it, also a table that gets there within a week. The statements that write to the table most often are named |
| `system.mutations` | Unfinished `ALTER TABLE ... UPDATE / DELETE` mutations with a recorded failed part and failure timestamp |
| `system.replicas` & `system.replication_queue` | Read-only replicas and replicas whose Keeper/ZooKeeper session expired, queues delayed `>= 5` minutes, and tasks failing with retry exceptions. A late replica names the replica that its oldest task comes from. If that is the replica itself, the incident also names the statements that wrote the most to the table, with their user and client and how much they wrote |
| `system.distribution_queue` | Blocked `Distributed` table send queues with pending on-disk batch files (exported with an opaque queue identity). While such a queue is stopped, the background read also looks through `system.query_log` for the newest `SYSTEM STOP DISTRIBUTED SENDS` of the last seven days that is about the table or about all tables, and the incident names who ran it. With `ON CLUSTER`, only the server where somebody ran it has logged who that was. The incident of any other server shows the statement without a user. If a newer statement about such sends can't be read, it names nobody and says so. ClickHouse forgets a stop when it restarts, so the read goes no further back than that |
| `system.disks` | Local disks that are 80% full. From 95% on somebody has to act. With saved days before it, also a disk that will be full within a month at the speed of these days. Inserts fail on a full disk, and large merges stop earlier. The report names the statements that wrote the most in this database. Other databases can use the disk too |
| `system.metric_log` | What the node did in each closed minute of the last hour, and how long its local disks took to answer the reads that the operating system's cache couldn't. From 1,000 such reads and 20 ms each on, `slow-storage` says that the storage is slow. A server that is short of CPU can make these reads look longer. Reads from object storage aren't in it |
| `system.asynchronous_insert_log` | Parsing and flush errors (`FlushError`) for asynchronous inserts |
| `system.query_views_log` | Failed materialized-view writes and successful writes taking at least one second, with the view, destination, and originating query ID |
| `system.query_log` on each configured node | Secondary executions linked by database, coordinator query ID and exact start time. Distributed family regressions compare mean coordinator duration over two adjacent windows of 15 minutes, or of 5 or 1 on a busy server, with at least five successful executions in each, a doubling of duration, and at least one additional second |
| `system.query_metric_log` | Recorded memory, peak memory, and sort and aggregation spill counts for the selected execution, where the server retained samples |
| `system.query_log` & `system.part_log` | Targeted follow-up of one recorded `query_id` plus concurrent part events on a named table during the 5 minutes preceding the execution’s end |

- **Your own statements**: A query from the editor or an agent can only read. It gets **30 seconds**, a table preview 5 and an estimated plan 10, and a result of more than 7 MiB is refused. How many rows and bytes it reads, its memory and its threads are up to the settings profile of the login.
- **Stopping a statement**: When you leave a statement or its time is over, Culprit sends `KILL QUERY` for the random ID of that one request. A login may stop its own statements if it can read `system.processes`. If ClickHouse doesn't confirm within 5 seconds that the statement ended, Culprit says that it may still run and keeps the connection closed until you have checked. It also stays closed after you leave a statement, because nobody waited for that answer.
- **Only the minutes that a read asks for**: ClickHouse sorts its logs by date and `event_time`. Culprit limits both, so a read of 15 minutes doesn't go over the whole day. Measured on 23.8.4 with 620,000 statements in twelve hours and 20,000 in the last 15 minutes: 40,000 rows instead of 1.24 million. 26.8.36 has an index of its own for the microseconds and read 40,000 rows either way. Versions in between weren't measured.
- **How much of a log one statement goes over**: A busy ClickHouse logs hundreds of statements a second, so each read of a log has a limit of its own, about one second of one core. In a poll these are 2.5 million log rows for the list of statements, 6 million for their timeline, 30 million for the failures, 40 million for the workers of a distributed query, 10 million for slow executions, 8 million for distributed families that got slower, 2 million each for views and asynchronous inserts, and 650,000 for the statements of a node in trouble. The question about one recorded run has 15 million, and so has the one for its plan and that of an earlier run, which goes over the log between the two. Each may also read 768 MiB of values. A statement has two rows in the log, and the failures go over it three times and the list twice, so the list covers 15 minutes up to about 690 statements a second and the failures up to about 5,500. The statements of a node in trouble go over it twice too, so they cover 5 minutes up to about 540 statements a second and the last minute up to about 2,700. That node is busy already, so this limit is lower. If only the last minute was read, the incident says so. With more than that, it names only statements that still run, and says that the log was too busy for the others.
- **A shorter time instead of no answer**: If a log has more than that, or the server doesn't answer in time, the read asks again for the last 5 minutes and then for the last one. A longer window goes through 24 hours, 6 hours, one hour and 15 minutes first. The answer is complete for the time that was read, and the coverage says since when that is, for each part on its own. The limits for incidents stay the same, so a failure that happens rarely can be missed there. If even the last minute has too much, the coverage names the limit, and `/ready` of a collector names the source under [`source-unread`](../collector.md#overdue-and-failing-reads).
- **What it was measured with**: A made-up log of 1, 5 and 20 million statements within 15 minutes, with one thread. On 26.8.36 with 1 million, the list took 0.6 seconds of CPU and the timeline 0.1. The list has room for about 60,000 different queries on 26.8 and 40,000 on 23.8. With more of them it asks again for the last 5 minutes. With 5 million, the failures took 0.7, distributed families 0.5 and the timeline 1.2. With 20 million, the last minute alone had 1.8 million statements, and its failures took 0.2 seconds and its workers 0.04. 23.8.4 needs up to three times as much, so the limits go by it: with 5 million statements, the last 5 minutes of the list took 3.7 seconds for 9.7 million log rows, the failures of all 15 minutes 1.0 for 30 million, the timeline 1.5 and distributed families 1.2 for 10 million each. One GiB of values took a second or more there. The question about one recorded run was measured with a log of 4 million statements within 15 minutes. If another log named the run, by its ID and one moment only, the question looks at 11 minutes: 16 ms, 16,384 rows and 4 MB on 26.8, and 55 ms, 2.5 million rows and 130 MB on 23.8, which has no index that finds an ID. With the exact times of the run it took 16 and 9 ms. The statements of a node in trouble were measured with 160,000 statements in 5 minutes, which is as much as their limit allows: 0.16 seconds on 26.8 and 0.2 on 23.8. With twice as many, the refusal and the last minute took 0.35 and 0.54 seconds together and read 772 and 548 MB. No statement needed more than 70 MB of memory. The search for who stopped a distributed table was measured on 26.8.82 and 26.3.89 with a log of seven days. With 20 million rows it took 0.34 and 0.31 seconds, read 340 and 331 MB and needed 9 and 7 MB of memory. With 20,000 stops and starts among 2 million rows it took 0.32 and 0.34 seconds. If each of these also had two comments of 2,000 characters, both releases refused it for its memory.
- **Per-request guardrails**: Culprit's own HTTP reads enforce an **8-second** statement timeout, **`128 MiB`** max memory usage, and an **`8 MiB`** HTTP response ceiling. Reads of the server's present state go over **`2,000,000`** rows and **`128 MiB`** at most. Not every release applies these two limits to a table that it makes up at that moment: 23.8 stopped a read of `system.settings` with them, and 26.8 didn't. There, the memory and the timeout limit the read. ClickHouse makes up the whole `system.replication_queue` in memory. 100,000 tasks took 116 MB on 26.8 and 26.3, and 0.08 and 0.06 seconds, and 103 MB and 0.1 seconds on 23.8. A queue of 200,000 was refused. By calculation, the limit is at about 115,000 tasks. With more, the incident about a late replica still opens and says that the queue was too long to name the source, but a task that fails again and again (`ReplicationRetry`) opens no incident. Unreadable tables and row caps appear explicitly in source coverage, single-node scans never claim cluster-wide health, and unconfirmed HTTP session shutdowns fence subsequent background collection.

### What the collector's reads cost

[`dev/clickhouse_read_cost.py`](../../dev/clickhouse_read_cost.py) measures each read on a ClickHouse 26.8 of its own: alone, beside load and with troubles that it has to report. [`26.8.json`](../../crates/engines/clickhouse/knowledge/src/reads/recipes/measured_cost/26.8.json) keeps the worst of these runs, and a test fails if a read sends other statements than those that were measured. These are the processor time of one read and its slowest statement on 26.8.83:

| Read | How often | Small server | Medium server | Large server |
|---|---|---|---|---|
| `clickhouse.activity` | every minute | 26 ms, slowest 26 | 28 ms, slowest 19 | 47 ms, slowest 82 |
| `clickhouse.node-health` | every 5 minutes | 119 ms, slowest 129 | 145 ms, slowest 121 | 375 ms, slowest 432 |
| `clickhouse.operational` | every 5 minutes | 635 ms, slowest 208 | 838 ms, slowest 476 | 2,511 ms, slowest 1,327 |
| `clickhouse.recorded-execution` | once for an incident | 53 ms, slowest 18 | – | – |
| `clickhouse.current-request-work` | once for an incident | 31 ms, slowest 20 | – | – |

The small server has 100 tables and logs 10 statements a second, the medium one 1,000 and 100, and the large one 5,000 and 500. The last two reads ask about one run, so only the small server was measured.

No statement should take longer than 500 ms, and `clickhouse.operational` doesn't keep to that on the large server. Its list of statements took 0.4 to 0.6 seconds alone and 0.8 to 1.3 beside load. Beside load, the read of distributed families that got slower took up to 1.3 seconds too, and the failures 0.7. The same measurement on other machines had slower runs: the list took up to 1 second on the medium server as well, and on the large one it reached 1.5. The collector stops a statement after 1.5 seconds and asks again for a shorter time. A poll that needs 2.5 seconds of processor time every 5 minutes takes 0.8% of one core. With 29 million rows in the log, the search for who stopped a distributed table took up to 1.1 seconds.

26.8 doesn't record the plans of its queries, so these numbers don't include reading two plans of a query that got slower.

### Investigating query cost and node health

In **Queries**, choose **Rank by** to find families by total elapsed time, CPU, bytes read, largest recorded execution memory, or p95 duration among successful executions. Each metric contributes candidates within the configured family cap. The denominator for elapsed time and executions covers all qualifying logged families. CPU totals require recorded CPU counters on every execution in that family. The p95 is a t-digest estimate and its successful sample count is shown beside it.

In a connected workspace, open **Plan** to inspect a sample execution. Culprit checks the slowest and largest successful requests saved for the family, starting with the slowest. A recorded plan belongs to the execution whose timestamps appear with it. **Actual** includes measurements from that execution. **Compiled** shows the recorded steps when the server omitted runtime statistics.

This lookup requires a readable `system.query_log.query_plan` and a plan logged for the original request. Culprit reads at most two samples and accepts plans up to 256 KiB each. When neither sample supplies a plan, a readable SELECT can still show a current estimate. Opening the tab never enables plan logging or reruns the sampled statement.

Open a family and inspect its slowest or largest successful execution. Each example retains its exact node, query ID, start and end times, memory, row and byte counts, and allowlisted profile events. Studio opens this evidence directly from the report. **Copy collector selection** requests a fresh exact-ID lookup while the log is available. The archive window’s native workload view can open the captured examples after the source log expires. Overlapping family captures keep their own window and population.

To attach an application endpoint to individual executions, add `culprit_endpoints=checkout,search` to the source connection URL and have the application set ClickHouse’s `log_comment` to the matching label. Each connection accepts up to 32 exact labels. Other comments are discarded at the database, and shared report exports omit endpoint labels.

**Live** shows current request memory and cumulative bytes read and written. **Health** charts the observed node’s CPU, resident memory, available memory, replica queue and running queries in completed UTC minutes. The chart readout includes concurrent merge, mutation and replica fetch maxima. Disk free space is sampled at the acquisition instant for each local disk. These measurements are shared across databases on that node. Missing logs, permissions or metric names limit their respective series. Select a metric tile or use the history selector to change the chart. Expand **Collection details** for coverage, original records and any permission or row-limit issues. Repeated operational faults are grouped by node, database, condition and query family or table. For parts-limit failures, completed table minutes show new parts, inserted rows and merge inputs alongside the error.

The macOS demo uses a local ClickHouse 26.8 server. [Top queries](../screenshots/clickhouse-top-queries.png) · [Execution details](../screenshots/clickhouse-query-details.png) · [Estimated plan](../screenshots/clickhouse-plan.png) · [Node health](../screenshots/clickhouse-health.png) · [Live sessions](../screenshots/clickhouse-live.png)

### Background telemetry and focused investigations

`culprit collect` captures the last 15 minutes of `system.query_log`, or [less on a busy server](#limits-and-evidence) (including resource-ranked families, successful execution examples and failed requests) alongside current MergeTree, mutation, replication and queue state:

```sh
culprit collect outbox init ./outbox
culprit collect once analytics --collection operational --outbox ./outbox
```

A fleet target scheduled for operational collection can automatically investigate a recorded query failure, a distributed family regression or a successful execution with substantial temporary writes or internal waits. The collector reports this follow-up as `clickhouse.recorded-execution`. It uses the original database incarnation, node, query ID and microsecond timestamps to look up the run. The logs of asynchronous inserts and of materialized views only have the query ID and one moment, so for these Culprit takes the run of that ID that was there then, if it ended at most 10 minutes later. The capture links back to that incident. It includes the terminal query record, up to five minutes of retained execution samples and, when one table can be identified, recent part events. The record says who ran the query, with which client and from where. A slow query counts as responsible if the processor worked on it for at least half of its time, and an asynchronous insert if ClickHouse can't read the rows that it sent. It has the text of the query as the server writes it without its values. If the log has only a part of the text, or if the text ends within a string, the incident shows no text and says why. An expired execution retains its original incident and an explicit outcome. Missing optional logs have independent coverage. For a parts-limit or disk-space failure on one identified table, the follow-up can record up to 16 inactive parts from that table for which cleanup attempted removal. Each row retains the disk bytes, part name, native cleanup decision and last attempt time. Studio labels this as a later observation. A shared reference can explain retained storage, while identifying an individual reader requires separate evidence.

A replica that takes no writes opens an incident once it has been read-only for 5 minutes. After a restart of Keeper every replica is read-only for a moment, and that is normal. The server says since when in `system.replicas.readonly_start_time`. ClickHouse has this column from version 24.10 on, and in later releases of 24.6 to 24.9. An older server doesn't say for how long. There the state is recorded, and it opens an incident once the replica is also 5 minutes behind. Writes that fail because of it count like all other failures.

For a distributed query regression, the original capture identifies the longest successful coordinator execution in each of the two adjacent windows. The follow-up reads the recorded plans for exactly those two requests when available. Archives shows whether the ordered operator types changed, with step, join, sort and aggregation counts for each execution. The comparison retains fingerprints and counts. The raw plans and their predicates stay out of the archive. A different operator tree is evidence about the two samples. Establishing the cause of a family-wide slowdown also requires their runtime measurements.

For a successful initial query lasting at least one second, Studio can show which operation wrote temporary data or what the execution waited for. The operational reader looks back 15 minutes at most on the connected node and considers executions attributed to the selected database.

| Evidence on one execution | Threshold | What to inspect |
| --- | --- | --- |
| Compressed temporary writes during sort, aggregation, join, DISTINCT, IN-set construction or packed part writes | 64 MiB for one operation | Compare input size, grouping or join keys, or insert batch size with a faster execution of that family. |
| Worker queue or CPU-slot wait recorded on the execution | 1 second of recorded wait | Check overlapping workload and scheduling policy on the same node. For global worker pressure, also inspect the shared node history. |
| Memory-overcommit wait | 1 second of recorded wait | Check node memory headroom and the limits in effect during the execution. |
| Global thread-pool lock or heavy read/write lock wait | 1 second of recorded wait | Check the lock mode and concurrent operations. Identifying a holder, object or physical page requires separate evidence. |

The incident retains the query family, execution, counter, unit and node. Wait time can accumulate across threads. Coverage depends on the server version and enabled profiling. 23.8 doesn't count what a join writes to disk, so such a join isn't seen there. A terminal scheduling failure or deadlock-avoidance exception opens an investigation from its own error record. Culprit excludes its reads using the reserved query ID format and SQL marker, including when the server rewrites parameterized SQL. [ClickHouse query log](https://clickhouse.com/docs/operations/system-tables/query_log) · [Native counter definitions](https://github.com/ClickHouse/ClickHouse/blob/26.11/src/Common/ProfileEvents.cpp)

A fleet target with an **Activity** schedule can also investigate a query while it is running. After the long-running threshold (5 minutes by default), `clickhouse.current-request-work` reads `system.processes` again for that user and query ID. The original and follow-up samples retain elapsed time, rows and bytes read and written, and available memory and CPU counters. Culprit checks the database, server and overlap with the originally observed execution before attaching the second sample. A missing row means the reader could no longer see that request.

The incident of such a query ends when a poll no longer has the query and has the requests of every login on the connected node. A login with `SELECT` on `system.processes` sees all of them, unless a row policy hides some. Each poll asks for the plan of `SELECT user FROM system.processes`, which has a filter then. In that case the poll names the missing right, and the incident stays open as [the collector's rule](../collector.md#when-no-read-can-show-the-end) says. This policy lets the reader see everybody. Create it only if `system.processes` has a row policy already, because on ClickHouse 23.8 the first one hides everything from the logins without a policy:

```sql
CREATE ROW POLICY culprit_reader_sees_all ON system.processes USING 1 TO culprit_reader;
```

For shared node incidents, run `culprit collect resources analytics --kind node --json` and use the returned identity as the resource of one shared fleet target. Schedule its `operational` collection once per node. The collector evaluates the five most recent completed UTC minutes from the current server lifetime. A CPU warning requires average utilization of at least 90% of cgroup quota in each minute. A memory warning requires at most 5% average cgroup headroom in each minute. A replicated-merge backlog must grow every minute, by at least eight tasks overall, and reach at least sixteen. The archive retains the measured values. A restart, missing metric or missing minute prevents the corresponding warning. Studio shows the same warnings in node health.

The shared-node schedule can also read five closed minutes of global job queue time from `system.metric_log`. It sums sampling intervals that start and end inside the same minute. The incident opens when jobs accumulate at least 60 seconds of queue time in each of the five minutes. This total can include overlapping waits across foreground and background jobs. A worker can record global queue time before it starts the query job, so the node total can rise even when individual query-log entries omit this counter. The node chart shows the measured totals even below the incident threshold. A missing metric, a restart inside the window or an incomplete window withholds the incident.

While jobs wait for a worker, or replicated merges pile up, the same read also asks who was at work in the last five minutes: `system.query_log` has the statements that ended, and `system.processes` those that still run. The incident names up to three statements, with their user and client, that had at least a tenth of the time of all threads, or made at least a tenth of the new parts. Statements of all databases count, and so do those that another server sent for a distributed query. New parts can also come from another replica, and then no statement of this node made them. A node without such a trouble isn't asked. If the server can't answer in time or the login may not read one of the two, the incident says so.

Replication and materialized-view incidents use facts already captured by the baseline. For replica delay, the oldest repeatedly postponed task on the same replica can supply the native reason category. A buffered async-insert flush and query failures with an unambiguous native match share one finding. The archive retains each original record. To inspect a distributed execution, select the published member databases in Archives. Each member reports its own matching worker requests and coverage.

For an on-demand lookup in Studio, expand the execution or failure and use **Copy collector selection**, then run `culprit collect once analytics --selection focus.json --outbox ./outbox` with the saved selection. For example,

```json
{
  "kind": "click-house-investigation",
  "focus": {
    "target": {
      "engine": "clickhouse", "database": "analytics",
      "location": {"kind": "server", "host": "ch.example.com", "port": 8443, "instance": "node-a"},
      "incarnation": "637839ab-45c7-4091-b729-94717b33d2e4"
    },
    "request": {"node": "node-a", "database": "analytics", "query_id": "example-id", "started_us": 1735732800000000, "ended_us": 1735732802000000},
    "table": "events"
  }
}
```

Sealed ClickHouse captures publish to either **Azure Data Explorer (ADX)** or a **ClickHouse** telemetry warehouse using independent source, recovery and warehouse credentials. See [collector configuration](../collector.md) and the [Helm chart](../../deploy/helm/culprit-collector/README.md).

## Verification

To measure SQL collection overhead, run `python3 dev/benchmark-clickhouse-source.py --baseline REVISION` with the Git revision you want to compare. It alternates both query sets on the same disposable node and synthetic query log, enforces the provider's query limits, and checks independent ranking winners. The reported latency sums serial server execution times. Network, outbox and warehouse delivery have separate costs.

`dev/smoke-clickhouse-source.py` boots a disposable ClickHouse container and verifies query-family aggregation, `TOO_MANY_PARTS` insert refusals, failed mutations, malformed asynchronous inserts, memory/group-by limit exceptions and spills from deliberately disk-backed queries, two concurrent queries sharing one CPU slot and a write waiting for a table lock. It then exercises the HTTP provider, archive recipe, focused lookup, read-only editor, the stop of a statement, the question about a lost read and plan parser through the library tests, which it builds first (`--provider-test` names a compiled test program instead; pass `--image` to test specific ClickHouse versions).

Two more tools are for manual runs only. `dev/benchmark-clickhouse-latency.py` measures how much scheduled catalog reads slow an application's requests on a disposable two-CPU node. `dev/smoke-clickhouse-worker-pressure.py` fills the worker pools of a CPU-limited local node and checks that the automatic queue incident is reported.

- Disposable smoke suite: [`dev/smoke-clickhouse-source.py`](../../dev/smoke-clickhouse-source.py)
- Declared ClickHouse sources: [`culprit-clickhouse/src/sources.rs`](../../crates/engines/clickhouse/provider/src/sources.rs)
