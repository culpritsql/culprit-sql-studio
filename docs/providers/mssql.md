# SQL Server

[Engine parity](../parity.md)

Culprit connects to boxed SQL Server (2017–2022+), Azure SQL Database, Azure SQL Managed Instance and Amazon RDS for SQL Server. Query Store supplies time-windowed workload intervals, historical plans and per-query wait categories; when Query Store is off or unreadable, Culprit falls back to the plan cache and DMVs with explicit retention boundaries.

## Connecting

Select **SQL Server** in Culprit SQL Studio or pass an ADO.NET, JDBC or `mssql://` connection string to the CLI. You can also import existing profiles from Azure Data Studio, VS Code (`mssql`), DBeaver or DataGrip with `culprit conn import`.

```sh
# Standard SQL login (password stored in OS keychain)
culprit conn add shop --env prod --url 'Server=tcp:db.example.com,1433;Database=shop;User ID=culprit_reader;Encrypt=strict'

# Azure SQL Database with Microsoft Entra ID (az login, Managed Identity, Workload Identity or device code)
culprit conn add shop-az --env prod --auth entra --url 'Server=tcp:shop.database.windows.net,1433;Database=shop'

# Private subnet via SSH jump host
culprit conn add shop-priv --env prod --ssh bastion@10.0.1.5 --ssh-key ~/.ssh/id_ed25519 \
  --url 'Server=tcp:10.0.2.15,1433;Database=shop;User ID=culprit_reader'
```

| Capability | Behavior |
|---|---|
| TLS encryption | `Encrypt=true` by default on remote hosts; TDS 8.0 `Encrypt=strict` supported for SQL Server 2022 and Azure SQL |
| Cloud authentication | Microsoft Entra ID (`az` CLI, device-code flow, Managed Identity and Kubernetes Workload Identity). Amazon RDS SQL Server uses SQL authentication plus optional CloudWatch / RDS posture enrichment (IAM DB auth tokens are not offered by RDS SQL Server) |
| Cloud discovery | Discovers Azure SQL servers/databases/elastic pools and AWS RDS SQL Server instances without touching application tables |
| SSH jump hosts | Built-in SSH tunneling (`--ssh`, `--ssh-port`, `--ssh-key`); see [SSH jump hosts](../ssh.md) |
| Environment safety | Passwords live in the OS keychain; `KILL` and measured plan execution are blocked on `prod` connections unless explicitly permitted |

### Read-only replicas

Save a readable replica as a connection of its own. A read-scale replica in Azure and a secondary behind a listener need `applicationIntent = "ReadOnly"`; a named replica of Hyperscale has a name of its own. If the server connects such a connection to the primary, each poll says so. The [collector guide](../collector.md#a-read-only-replica) has an example.

Culprit asks a replica for the same evidence as its primary, except where only the primary has it:

| What a replica shows | Evidence |
|---|---|
| Its own | Sessions, requests, blocking, waits, memory, tempdb, the plan cache, deadlocks, the load of the server or the pool, missing indexes, how often an index was used, index operations and damaged pages |
| The same as the primary | Tables, columns, indexes, constraints, triggers, partitions, statistics and settings. A scoped setting can have a value for replicas (`value_for_secondary`), and then that one counts. Temporary statistics of a replica are left out, because SQL Server keeps them itself |
| The primary's | Query Store and its history. A trouble in it is one incident, also if Culprit observes both |
| Nothing | Change data capture and the log components of Hyperscale. The answer names the reason |
| Not documented | The change feed, automatic tuning, full-text populations, the version cleanup, and the backups of Azure SQL Database. Culprit asks, and never takes an empty answer of a replica as proof |

A replica can't be changed. A finding of such a scan therefore says that its fix has to run on the primary. If the database is only set to read-only, or is a snapshot, the finding says that instead.

| Evidence area | Scope on replicas and secondary populations |
|---|---|
| Query Store history | Shared database catalog with separate native replica groups when secondary Query Store capture (`READ_CAPTURE_SECONDARY`) is enabled. Ordinary scans read the shared history once and persist independent per-population reports |
| Selecting a population | Inspect a specific replica role/group with `culprit scan shop --workload-population <ID>`, `culprit changes shop --workload-population <ID>`, or Studio's **Query history** population picker. Reports never silently blend primary and secondary populations |
| Activity and waits | Reflects the connected replica's live requests, locks, wait counters and queues for workers and memory. Each such read names the server that answered. For a database in an elastic pool it also names the pool's process, if the login sees when the server started. Hyperscale replica continuity checks native database/replica identity and process epoch before linking follow-up reads. According to Microsoft's documentation, the other tiers of Azure SQL Database have no replica ID. There the writable copy is one member and its readable copies are another, and only the start of the process tells two readable copies apart. This hasn't run on those tiers yet |
| Retained actual plans | `LAST_QUERY_PLAN_STATS` plans are attached only when native execution-group provenance matches; otherwise the captured plan remains inspectable with its limitation noted |
| Unused-index verdicts | Local `sys.dm_db_index_usage_stats` counters on one member never prove an index is unused on secondaries. After at least 7 days an index without reads is reported as Low with a reminder to check the replicas. The statement to disable or drop it is withheld unless every read-serving member is covered |

See Microsoft's [read-scale monitoring](https://learn.microsoft.com/azure/azure-sql/database/read-scale-out#monitor-and-troubleshoot-read-only-replicas) and [Query Store for secondary replicas](https://learn.microsoft.com/sql/relational-databases/performance/query-store-for-secondary-replicas) guides for native replica capture requirements.

## Permissions and setup

Culprit probes effective permissions and Query Store state up front. Missing privileges never fail a scan: unavailable views become explicit coverage notes with the exact `GRANT` needed.

```sql
-- SQL Server 2022+ (least-privilege performance state + plan XML)
USE [master];
CREATE LOGIN [culprit_reader] WITH PASSWORD = '<strong-password>';
GRANT VIEW SERVER PERFORMANCE STATE TO [culprit_reader];

USE [shop];
CREATE USER [culprit_reader] FOR LOGIN [culprit_reader];
GRANT VIEW DATABASE PERFORMANCE STATE TO [culprit_reader];
GRANT SHOWPLAN TO [culprit_reader];
GRANT VIEW DEFINITION TO [culprit_reader];
```

- **`VIEW DEFINITION`** shows the login the tables, columns and indexes of the database, not their rows. Without it SQL Server leaves out every object that the login may not use and raises no error. Culprit then says that its lists of tables and indexes can be incomplete, and names this right. An incident then shows a procedure, a locked table or the table of a page by its number and not by its name, and it can't say which statements write to a page that others wait for. A saved plan with a table-valued parameter keeps everything but the columns of that table type, and names the right too.

- **`VIEW ANY DATABASE`** shows a login the names of all databases on a SQL Server, and `public` has it by default. The performance counters of one database need it, because they go by its name and Culprit compares that with the names of the others. If somebody took this right away, only these counters are missing, and Culprit names the right.

- **`VIEW ANY DEFINITION`** is optional. With it a login also sees how full tempdb's log is and, on SQL Server 2022 and later, what tempdb keeps of its own metadata in memory. On a server with availability groups it also shows the names and the settings of each group and replica, which `sys.availability_groups` and `sys.availability_replicas` leave out otherwise. How far each replica is behind is there without it. Culprit names this right for whatever is missing. SQL Server also accepts `VIEW DEFINITION` in tempdb, but every start of the server makes tempdb anew, and the right is gone then.

- **SQL Server 2017–2019**: Replace the `PERFORMANCE STATE` grants above with `GRANT VIEW SERVER STATE TO [culprit_reader];` in `master` and `GRANT VIEW DATABASE STATE TO [culprit_reader];` in the target database.
- **Azure SQL Database**: Grant `VIEW DATABASE STATE` and `SHOWPLAN` inside the target user database. `VIEW DATABASE PERFORMANCE STATE` alone isn't enough for the collector's activity poll.
- **Azure SQL elastic pools, Basic, S0 and S1**: These rights on the database are enough for the sessions, the requests, Query Store and the database's own counters. For the [locks](https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/sys-dm-tran-locks-transact-sql) Microsoft asks for the server role `##MS_ServerStateReader##`. Culprit asks for them without the role too, and uses what Azure shows. If Azure refuses, an incident still names who blocks whom, the locked table and the blocker's SQL. It then calls a running statement of the blocker only probable, and can't say whether the last request of an idle one took the lock. Azure doesn't show the open transactions of the sessions without the role either, and neither a poll nor an incident can then say since when one has been open. Live doesn't show which lock a session waits for. Both name the role. The server role `##MS_ServerStateReader##` can also give the collector access to workers, tasks, running plans, the plan cache, the oldest open transaction, how full the log is, the persistent version store and [index usage](https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/sys-dm-db-index-usage-stats-transact-sql). If Azure denies the usage read, Culprit keeps the index list and sizes, marks usage as unknown and names the missing role. The collector's regular reads work the same way: without the role only these sources are missing, and each gap names it. Only that role shows when the server started. An incident opens without it too, except on a copy outside Hyperscale that only answers reads: all of these copies have the same name, and without the start nobody knows which one answered. To know that the server ran through between two polls, Culprit looks whether its own connection is still the same one, and on Hyperscale also whether a session that it saw before is still there. If it can't know, an incident about a page or another shared resource goes on and says that nobody knows whether the server restarted in between. An incident about a blocker that only its session number identifies ends then, and if the blocking goes on, a new one opens. A question about a running request leaves out what its finished runs have used, and names the role. Some questions are about one run of the server: who holds the locks of a chain, which page a request waits for and who writes to it, who has the memory for queries, and what holds up a compilation. The collector doesn't ask these without the start, and the incident names the role. A capture of the log components of a Hyperscale database has all of them without it, counts as partial and names the role.
- **Query Store (recommended)**: Enable Query Store with wait capture for time-windowed intervals, plan regression tracking and wait-category attribution:

```sql
ALTER DATABASE [shop] SET QUERY_STORE = ON (
    OPERATION_MODE = READ_WRITE,
    WAIT_STATS_CAPTURE_MODE = ON
);
```

## Workload and plans

| Capability | SQL Server source and behavior |
|---|---|
| Statement workload | `sys.query_store_runtime_stats` over the selected time window; falls back to `sys.dm_exec_query_stats` plan-cache counters when Query Store is off |
| Period comparison | Native Query Store interval slicing (`culprit scan --since`, `culprit changes`), or saved-scan deltas when reading the plan cache |
| Captured & imported plans | Stored Showplan XML from Query Store / plan cache, plus offline `.sqlplan` and XML import in Studio, CLI and [Culprit Explain](https://explain.culpritsql.com) |
| Estimated vs measured plans | Estimated Showplan never executes user SQL; explicit measured runs use `SET STATISTICS XML ON` inside a rolled-back transaction |
| Retained last actual plan | Reads `sys.dm_exec_query_plan_stats` on SQL Server 2019+ and Azure SQL when `LAST_QUERY_PLAN_STATS = ON` |
| Runtime spread & PSP | Tracks min, avg, max and stdev per plan, preserves SQL Server 2022 Parameter Sensitive Plan (`PSP`) dispatcher-to-variant relationships without double-counting executions, and surfaces Query Store plan-forcing state |
| Compilation & gateways | Reads Query Store compile counts, durations and working memory alongside `RESOURCE_SEMAPHORE_QUERY_COMPILE` waits and Resource Governor gateway thresholds |

Culprit keeps compilation counters, cached plan sizes, execution memory grants and runtime intervals on their own native clocks:

- **Query identity verification**: Compilation metrics link to SQL text only when `query_id`, initial compile timestamp, `query_hash` and context settings match; reused IDs or post-reset counters are never mixed across epochs.
- **Temporary space semantics**: Query Store's tempdb metric represents average 8-KiB pages used weighted by executions—not total written bytes, peak concurrent footprint, or proof of a sort/hash spill.

## Live activity and waits

Live combines `sys.dm_exec_sessions`, `sys.dm_exec_requests`, `sys.dm_tran_active_transactions` and lock views to render active queries, idle-in-transaction blockers, live operator progress (`sys.dm_exec_query_profiles`) and sampled server wait deltas.

- **Blocking on a writable database**: The follow-up names the blocker, its text and its open transaction on Azure SQL Database, Azure SQL Managed Instance and every edition of SQL Server 2022. A person can also ask it on SQL Server 2025. It was tested against SQL Server 2022 Enterprise. For the other editions, SQL Server 2025 and Managed Instance the tests use written rows only. It first reads who waits for whom and checks that answer. After that, one query each brings the SQL, which statement took the lock and the name of what was locked. If one of them runs out of time or is refused, the incident says which and why, and keeps the rest. After a second time limit nothing more is asked. The schema locks come last, because their list takes longer the more locks the server holds. If an idle session's transaction began before its last batch, no batch is proven. The incident then names the last batch as a possible cause if that batch changes the locked object by its full name. On Azure SQL Database only the owner of the database sees how another session's request was started. Without that, the incident proves the statement of a batch or a procedure that the client called directly, and of a parameterized statement with named parameters. It never confirms one whose parameters are called `@0` or `@1`, because SQL Server names its own that way, and says why it leaves a statement open. One follow-up sends at most 15 queries, 17 for a wait on a schema lock and 14 if the wait is over by then. A measured one on SQL Server 2022, whose query for the SQL was stopped after 1.3 seconds, sent 12 and still named the statement that took the lock and the table. The next one sent 11 and brought the SQL.
- **Schema-lock blocking chains**: On SQL Server 2022 Enterprise outside an availability group, focused blocking analysis also traces queued DDL (`Sch-M` / `Sch-S`) back to the upstream transaction holding incompatible locks and lists downstream waiters blocked behind the queued schema change using the locks that SQL Server lists.
- **Servers with many blocked sessions**: `sys.dm_os_waiting_tasks` says in one row who waits for what and for whom, but its work grows about eightfold when the sessions behind one lock double. On SQL Server 2022 one read took 36 ms of processor time with 300 of them and 0.2 seconds with 600. So Culprit takes waits from requests, workers, tasks and locks, and asks that view only while at most 256 tasks wait for locks. With more, it doesn't know which parallel tasks wait for a page, which task holds that page, or since when a task has waited for a worker, and the answer says so. `sys.dm_tran_locks` is read once per statement. No counter of SQL Server says beforehand how many locks that lists: one counts what is locked and not the locks, and the other stays high for a while after a large transaction has released its locks. So the time limit of the statement protects the server. It is one second for the question which statement of a chain took a lock and for each look at the queue behind a schema lock, and two seconds for Live. If the time runs out, the answer says so and which part is missing because of it. On a busy test server one list of 100,000 locks took 0.2 to 0.4 seconds of processor time, and one of 240,000 took 0.6 to 1.1 seconds. So Live reads the next one only after fifty times as long, at most a minute later. Until then it shows the last list with its time, and whoever began to wait later appears without the lock. A new wait for a schema lock brings one more list at once, and so does a person who asks: with the button beside that note, by resuming Live, or with `culprit live` and `culprit blocking`. An agent's questions wait like the refresh does.
- **Who has the memory that others wait for**: If a request waits for query memory, the poll also asks SQL Server in which queue every request on the server has its memory. Each resource pool has two of these queues, one only for small queries, and only requests in the same queue compete. Azure SQL Database hides the pool, and another server can refuse the list. Then Culprit goes by the workload group, because all requests of a group are in the same pool: whoever has at least 5 MB in the group of those who wait is named as likely, and the answer says why. If several groups wait, or the group isn't known either, everybody with memory is listed and nobody is blamed
- **Shortages**: Live names who has the memory for queries that other sessions wait for, and who writes to a log while the server limits how much is written to it, by the same rules as an incident. If somebody waits for memory to run a query, one more question at the end asks in which queue for memory each request is. It needs no such memory itself. A login that may not ask it still gets the rest, and the answer says what is missing. Who has the worker threads or the memory to compile isn't part of this read. Live then names the read with which a collector asks for that.
- **Wait category discipline**: Query Store wait categories, `THREADPOOL` worker starvation, CPU, compilation and memory-grant waits remain distinct; aggregate wait totals never invent a specific blocking session.
- **System health deadlocks (SQL Server 2017+ & Managed Instance)**: When `system_health` writes to one file, configured by its name alone or by its full local or UNC path, Culprit reads retained deadlock graphs via catalog metadata without querying `sys.dm_xe_session_targets` (which forces target flushes). SQL Server writes a deadlock into the file up to two minutes after it happened. If somebody has given the session another `MAX_DISPATCH_LATENCY`, Culprit goes by that one plus a minute, and by an hour if it has no limit. So the collector's poll goes on from its last position in the files and also finds the late ones. It asks for the newest deadlocks first, in small steps that together take less than a second, however large the files are. If a storm has more than that, the answer says since when deadlocks are still unread, and the next polls bring them. If SQL Server has removed a file with unread deadlocks, their time is recorded as a gap. The app, `culprit deadlocks` and MCP read the files the same way and show the newest 50 deadlocks. If there are more, if one report alone has more, or if there was no time for all of them, the answer says so.
- **System health failures (SQL Server 2017+ & Managed Instance)**: `native-failures` looks through the files of `system_health` for errors, cancelled requests and deadlocks, the newest file first. It keeps the newest 128 of them, or fewer if their statements are so long that they don't all fit into one answer. A failure whose event has more than 256 KB, or whose statement has more than 64 KB, stays in the list without its statement. It gets the newest ones first, in small steps that together take less than a second. If there are more, it says back to which time the list is whole, or since when newer ones may be missing, and an incident then says "at least" so many times and back to when that is known. If a filter of the session may have kept failures out of the files, the report says that too. The collector remembers the list and how far it got, so its next read only asks for what is new and for the older ones that still wait. It keeps this only in its memory, for the server and its last start: after a restart of the collector it begins again. It also finds the files of a new server, where SQL Server stores only their name and not their folder.
- **The files of `system_health`**: Both reads need to know where the newest file ends. Windows only updates the size in its list of a folder when somebody opens a file, so there Culprit opens the newest one first and then asks for the list. `sys.dm_os_host_info` says which system it is. A Managed Instance isn't asked for the list, because nobody has measured its answer, and another server can refuse it. One pattern then stands for all files, and a read goes on by time instead of by place. That way was only tested against a made-up server. If somebody sets the clock of the server back, new deadlocks and failures can be missing until the clock has passed the old time again.
- **Session control**: Outside `prod` connections, Studio exposes `KILL <spid>` (SQL Server provides session termination rather than a separate query-cancel verb).

### Opt-in live & diagnostic readers

Heavy DMV projections are disabled during ordinary scans and Live polling so routine diagnostics stay fast and predictable. Request them explicitly on the CLI (`culprit scan <conn> <flag>`) or via `culprit collect once <conn> --collection <recipe>`:

| Opt-in reader | CLI scan flag / collector recipe | What it captures and safety bounds |
|---|---|---|
| Observed page-wait targets | `--page-wait-targets` / `page-wait-targets` | Maps up to 8 distinct `PAGELATCH_*` / `PAGEIOLATCH_*` wait pages via `sys.dm_db_page_info(..., 'LIMITED')` (rowstore leaf/branch, heap, PFS/GAM/SGAM) plus up to 8 partition counter points; 18-batch, 1s statement / 5s total budget, gated on Azure SQL resource pressure |
| Current execution memory | `--collect-request-memory` / `current-request-memory` | Captures active/queued `sys.dm_exec_query_memory_grants` reservations, usage, workers and SQL Server 2017+ workload-group tempdb usage/limits; 200-row, 9-query, 3s/10s budget |
| Task-level tempdb space | `--task-space` / `task-space` | Captures `sys.dm_db_task_space_usage` user/internal allocation & deallocation page counters per task; 200-row, 1s/5s budget (see details below) |
| Out-of-memory events | `--memory-failures` / `memory-failures` | Reads up to 128 retained `sys.dm_os_out_of_memory_events` rows on Azure SQL Database & Managed Instance; 3s/10s budget (see details below) |
| Boxed process CPU | `mssql.process-cpu` (collector) | Captures SQLOS user/kernel CPU totals, Resource Governor pool CPU totals and latest scheduler-monitor ring-buffer sample; 10 dispatches max |
| MI resource history | `mssql.mi-resource-stats` (collector) | Streams up to 512 15-second intervals (max 2h window) from `sys.server_resource_stats` on Managed Instance; 1s/5s budget |

### Task-level temporary-space observations

`culprit scan shop --task-space` (and `--collection task-space`) opts into [`sys.dm_db_task_space_usage`](https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-views/sys-dm-db-task-space-usage-transact-sql) when investigating active `tempdb` growth. Scans and the collector ask for it on SQL Server from 2017 on, Managed Instance and Azure SQL Database. It was tested against SQL Server 2017, 2019, 2022 and 2025.

- **Four exact 8-KiB page counters per task**: User allocations, user deallocations, internal allocations and internal deallocations per `(session_id, request_id, exec_context_id)`.
- **Strict attribution**: Cached temp tables, deferred drop cleanup and earlier statements in the same batch affect task counters. Checked current SQL is attached as an investigation candidate—not proof of peak footprint, spill duration or allocator ownership.
- **Hard ceiling**: Capped at 200 task rows + 1 overflow witness, 1-second statement timeout and 5-second total budget, with no server-side sort, plan XML fetch or OS stack walk.
- **Rights in an elastic pool, on Basic, S0 and S1**: Microsoft's page asks for the server role
  `##MS_ServerStateReader##`. Culprit asks without it too. If SQL Server shows tasks, an incident can open from them, and
  the answer says that others may be missing and names the role. If it shows none, a regular read keeps that as a part of
  the answer, and a scan or a question has no answer. If it refuses, the regular read rests for longer each time, up to 15
  minutes. Each of these answers names the role.

### Automatic collector jobs

Standard monitoring enrolls supported SQL Server and Azure SQL Database baselines by default.
Run `culprit collect service validate --config ./collector.json --json` to check each target's
jobs, periods and enrollment gaps. Use the same admission group for all members of one elastic pool.
Each database needs its own permissions. Polls check current activity separately from the
[closed Query Store interval reader](../collector.md#sql-server-query-store-in-standard-mode).
SQL text and Showplan XML can arrive after their execution counts. Where the source hides, evicts or
limits a body, the corresponding definition retains that reason.

### Azure SQL deadlock events

For **offline event analysis**—with zero database credentials or server changes—open binary `.xel` or exported XML files directly in **Studio** (**Plans → Open events XML**), drag-and-drop into **[explain.culpritsql.com](https://explain.culpritsql.com)**, run `culprit logs ./events.xel --input-format mssql-xe-xel`, or invoke MCP's `analyze_event_xel` / `analyze_event_xml` tools. Binary `.xel` framing, QPC-derived UTC timestamps, attention/timeout events, errors and multi-victim deadlock graphs are decoded locally in Rust/Wasm.

For **live Azure SQL Database scans**, Culprit **never** reads Azure SQL's internal `dl` session ([Microsoft advises against reading it](https://learn.microsoft.com/en-us/azure/azure-sql/database/xevent-db-diff-from-svr#best-practices) due to availability impact). Instead, an administrator can optionally create this bounded database-scoped ring buffer; Culprit only reads it if it already exists with these exact caps (`<= 1024` KiB, `<= 256` events):

```sql
CREATE EVENT SESSION [culprit_deadlocks] ON DATABASE
ADD EVENT sqlserver.database_xml_deadlock_report (
    ACTION (package0.event_sequence)
)
ADD TARGET package0.ring_buffer (
    SET max_memory = 1024, max_events_limit = 256
)
WITH (
    MAX_MEMORY = 2048 KB,
    EVENT_RETENTION_MODE = ALLOW_SINGLE_EVENT_LOSS,
    MAX_DISPATCH_LATENCY = 5 SECONDS,
    STARTUP_STATE = ON
);
ALTER EVENT SESSION [culprit_deadlocks] ON DATABASE STATE = START;
```

Provision the session once on each writable database that needs live graphs. The reader checks the
running session and bounded target before reading events. A missing, stopped or incompatible session
leaves coverage unavailable. The ring buffer clears on restart and overwrites older events, so an
empty buffer only describes the currently retained events.

SQL Server puts all deadlocks that it finds at the same moment into one report. From about 25 of them on, the report can
be too large for this session, which then drops it. The session counts what it drops, and Culprit compares the counter
with the one of its last read. So the answer says when deadlocks can be missing.

### Azure SQL failures

Azure SQL Database has no `system_health` session that Culprit can read. A second event session, `culprit_events`, is
optional. With it, an incident opens within a few minutes when the database runs out of memory or space, when data is
damaged, or when the same statement runs into lock timeouts, write conflicts or cancelled requests again and again. Without
it, Culprit still sees waits, blocking and the failed runs in Query Store, but not these errors, and the report names the
missing session. Culprit never creates, starts or changes a session itself. An administrator creates it once in each
database:

```sql
CREATE EVENT SESSION [culprit_events] ON DATABASE
ADD EVENT sqlserver.error_reported (
    ACTION (package0.event_sequence, sqlserver.client_app_name, sqlserver.client_hostname, sqlserver.database_name,
        sqlserver.session_id, sqlserver.sql_text, sqlserver.username)
    WHERE (severity >= 17 OR error_number = 1222 OR error_number = 3960 OR error_number = 3961)
),
ADD EVENT sqlserver.attention (
    ACTION (package0.event_sequence, sqlserver.client_app_name, sqlserver.client_hostname, sqlserver.database_name,
        sqlserver.session_id, sqlserver.sql_text, sqlserver.username)
)
ADD TARGET package0.ring_buffer (
    SET max_memory = 1024, max_events_limit = 256
)
WITH (
    MAX_MEMORY = 2048 KB,
    EVENT_RETENTION_MODE = ALLOW_SINGLE_EVENT_LOSS,
    MAX_DISPATCH_LATENCY = 5 SECONDS,
    STARTUP_STATE = ON
);
ALTER EVENT SESSION [culprit_events] ON DATABASE STATE = START;
```

Culprit reads it every five minutes. While the database is short of something, for instance while its log is busy, that read
waits, so the incidents about these errors come later. The session keeps up to 256 events until then.

It keeps the newest 256 events at most, in 1 MB of memory plus 2 MB for its buffers. Culprit reads no session that may keep
more. The filter leaves out errors that say something about one statement, such as a duplicate key, and harmless messages
that would push the others out. A report therefore says that a filter can have kept failures out. Deadlocks belong to
`culprit_deadlocks`. A session that also records them is fine: while Culprit can read `culprit_deadlocks`, each deadlock
opens one incident, from there.

It needs the right `CREATE ANY DATABASE EVENT SESSION`. The statement follows Microsoft's pages about
[event sessions](https://learn.microsoft.com/en-us/sql/t-sql/statements/create-event-session-transact-sql) and
[their limits in Azure SQL Database](https://learn.microsoft.com/en-us/azure/azure-sql/database/xevent-db-diff-from-svr).
To remove it, together with everything in its memory:

```sql
DROP EVENT SESSION [culprit_events] ON DATABASE;
```

### Retained out-of-memory observations

`culprit scan shop --memory-failures` (and `--collection memory-failures`) reads [`sys.dm_os_out_of_memory_events`](https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-out-of-memory-events?view=azuresqldb-current) on **Azure SQL Database** and **Azure SQL Managed Instance** (boxed SQL Server is excluded because Microsoft marks the view unsupported there).

- **Shared hosting scope**: Reports instance-wide (Managed Instance) or elastic-pool / hosting-level memory events rather than blaming the current database or a specific query.
- **Bounded projection**: Reads at most 128 rows without server-side sorting, joins or JSON parsing inside a 3-second statement / 10-second total budget. If the server keeps more, Culprit asks for the times of all of them, up to 4,096, and then for the newest ones. The report and the incidents then say back to when the list goes. It is keeping offset-free native event timestamps separate from UTC capture bounds.
- **Incidents**: On a Managed Instance an event opens an incident of the instance, and in an elastic pool one of the
  pool. Culprit asks nothing more after an event of a pool, because SQL Server names neither the database nor the
  statement, and each question looks at one database.
- **Rights in an elastic pool, on Basic, S0 and S1**: Two server roles matter here, according to Microsoft's
  documentation. The view itself needs `##MS_ServerPerformanceStateReader##`, and a right on the database isn't enough.
  Without it SQL Server refuses the read, no event is stored, and the answer names that role. The start of the pool's
  process needs `##MS_ServerStateReader##`. An incident opens without it too, because each event says when it happened,
  and the answer names this role.
- **An empty view**: It doesn't mean that memory was enough. SQL Server doesn't record every event.

## Schema and indexes

Catalog and DMV readers inspect tables, columns, constraints, statistics (`DBCC` is never executed), persisted columnstore configuration (compression delay, ordered columns), partition functions/schemes, triggers, index definitions, `sys.dm_db_index_usage_stats` and optimizer missing-index DMVs.

- **Reversible index cleanup**: Eligible unused nonclustered indexes (verified over `>= 7` days across all readable replicas, excluding clustered, unique and constraint-backing indexes) recommend `ALTER INDEX ... DISABLE` first—stopping write maintenance while keeping metadata intact so `ALTER INDEX ... REBUILD` can restore it instantly.
- **Offline SQL migration linting**: `culprit lint-sql migrations/ --format sarif` (and `--write` safe autofixes) checks T-SQL DDL for table-locking rewrites, missing `ONLINE = ON` / `LOCK_TIMEOUT` guards, unindexed foreign keys and destructive changes in CI or VS Code.
- **Opt-in schema & operational collector datasets**: Beyond core schema/workload polling, `culprit collect` supports bounded targeted captures for `objects`, `triggers`, `partitions`, `cached-definitions`, `retained-plans`, `query-compilation`, `cached-runtime`, `columnstore-rowgroups`, `backup-history`, `agent-jobs`, `cdc`, `change-feed`, `hyperscale-log-components`, `suspect-pages`, `full-text-populations`, `table-memory`, `numa-nodes` and `tempdb-metadata-memory` (`sys.dm_db_xtp_memory_consumers` on SQL Server 2022+). Every capture replay works offline via CLI and MCP `analyze_capture`.

## Limits and evidence

A failed SQL Agent run can identify the last failed step from its retained history. The step must be the record that the Agent wrote for this job just before the run, on the same server and with consistent execution times. The incident links directly to the recorded step. If another record came between them or a later step succeeded, the incident shows only the failed run.

One read of the Agent takes at most 128 jobs, 256 steps and 256 records of the history. Jobs whose last run failed come first, with their steps, their last failure and the step before it. Each list has places of its own, and one that is cut says how many rows the server has. The read looks only through the newest 10,000 records of the history.

- **Session guardrails** apply `LOCK_TIMEOUT 2000`, `DEADLOCK_PRIORITY LOW` and `READ UNCOMMITTED` where appropriate. Each statement carries `/* culprit */` for attribution. A timed-out definition batch may retry with fewer IDs after confirmed shutdown and a fresh admission. Unconfirmed cancellation blocks further reads against that source.
- **Confirmed cancellation**: Background telemetry owns each TDS connection until completion or confirmed cancellation; if driver cancellation remains uncertain, the workspace fences further background polls rather than leaking orphaned sessions.
- **Azure SQL pressure admission**: Heavy background recipes verify database CPU, instance CPU, worker %, data I/O and log-write pressure before running and abort immediately when pressure is elevated.
- **Operational scope**: Transaction log occupancy (`log_reuse_wait_desc`), filegroup space, shared `tempdb` user/internal/version-store allocation, last recorded `DBCC CHECKDB` timestamp (`DATABASEPROPERTYEX`, never running `DBCC CHECKDB`), and identity/sequence exhaustion bounds keep their exact database vs instance scope. See the shared [evidence rules](coverage.md) and [collector source coverage](../collector.md).
- **Damaged pages**: `damaged-pages` names the pages of this database that `msdb.dbo.suspect_pages` still lists as damaged: a page that couldn't be read, one with a wrong checksum, and one that was only partly written. A scan reads the newest ten pages by file and page number, says how long ago SQL Server met each of them by the server's own clock, and counts the others. It also names the last `DBCC CHECKDB` without an error and how the database verifies its pages. Restored, repaired and deallocated pages are no finding. Azure SQL Database has no such list. The collector reads it every 15 minutes with `mssql.suspect-pages`, not every five as most other reads. So an incident can begin and end up to 15 minutes after the list changed, or later if the server was too busy for the read. The first damaged page opens one incident of its database, however old it is. A later page joins that incident and is named first, and the incident ends when no page is listed as damaged any more. Pages last met before the database was created or renamed count too, and the text says that they can be from another database that had its number before.
- **Free disk space**: Culprit doesn't read how much space a disk has left. A file that has to grow before it reaches its maximum can stop earlier, and the finding says so.

## Verification

Exercised against **SQL Server 2022** and **Azure SQL Database**, with saved snapshots, `.sqlplan` / `.xel` corpora and offline golden replay tests. Spin up the local Docker fixture with planted indexing, parameter-sensitivity, blocking and deadlock scenarios in [`dev/mssql/README.md`](../../dev/mssql/README.md).

All declared SQL Server sources and capability locks live in [`culprit-mssql/src/sources.rs`](../../crates/engines/mssql/provider/src/sources.rs).
