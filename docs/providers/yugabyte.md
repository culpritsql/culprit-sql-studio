# YugabyteDB

[Engine parity](../parity.md)

Culprit ships a dedicated **YugabyteDB** provider (`crates/engines/yugabyte/provider`) built specifically for YSQL over DocDB. While YSQL speaks the PostgreSQL wire protocol, Culprit never applies PostgreSQL heap, buffer-cache, `VACUUM` or wraparound assumptions to DocDB's distributed LSM/tablet storage.

## Connecting

Select **YugabyteDB** in Studio or pass `--engine yugabyte` (`ysql` and `yugabytedb` are accepted aliases) or a `yugabyte://` URL on the CLI. Defaults are port `5433` and user/database `yugabyte`.

```sh
# Direct YSQL node connection (remote TLS verifies server certificates by default)
culprit conn add shop --env prod --url 'yugabyte://culprit_reader@yb-1.example.com:5433/shop'

# Private YugabyteDB cluster through an SSH jump host
culprit conn add shop-priv --env prod --ssh ops@bastion.example.com --url 'yugabyte://culprit_reader@10.0.8.11:5433/shop'
```

- **Automatic engine guard**: If you accidentally connect to YugabyteDB using the PostgreSQL provider, Culprit detects YSQL during the lightweight probe (before touching storage APIs) and prompts you to switch to **YugabyteDB**.
- **Direct YSQL backend vs Connection Manager**: Session-state operations (such as virtual index testing with `hypopg` and targeted session actions) verify a direct YSQL backend and refuse multiplexed YugabyteDB Connection Manager workers. Cloud IAM/Entra bearer tokens are refused on this provider.

## Permissions and setup

Grant `pg_read_all_stats` for full statement, plan-cache and ASH visibility across roles, and optionally `yb_db_admin` if you want to see who holds the lock that a session waits for, and host CPU/memory and TServer memory-tracker metrics:

```sql
CREATE ROLE culprit_reader WITH LOGIN PASSWORD '<strong-password>';
GRANT CONNECT ON DATABASE shop TO culprit_reader;
GRANT pg_read_all_stats TO culprit_reader;

-- Optional: enables yb_lock_status() for who waits for whom, and yb_servers_metrics() for
-- shared node CPU & TServer memory limits
GRANT yb_db_admin TO culprit_reader;

-- Optional, from 2026.1.2 on: lets Culprit ask other nodes why a request waited, if the node it is connected to doesn't
-- know, and who kept a slow one busy. YugabyteDB calls these views a tech preview
GRANT SET ON PARAMETER yb_enable_global_views TO culprit_reader;
```

YugabyteDB hides the column statistics of a table from a login that may not read the table, and raises no error. Culprit then says in the report that the list can be incomplete, and names the right. The [PostgreSQL guide](postgres.md#permissions-and-setup) has the optional grant for that.

### Node-local vs cluster-wide statistics

By default, YSQL statistics (`pg_stat_statements`, `pg_stat_activity`, index counters) are **node-local** to the TServer you connect to, and Culprit labels that scope clearly. If an administrator has enabled YugabyteDB's [cluster-wide database views](https://docs.yugabyte.com/stable/launch-and-manage/monitor-and-alert/cluster-wide-db-views/) outside Culprit, the provider reads them automatically and verifies every node's contributor status and reset epoch.

To expose cluster-wide reset timestamps and metric settings alongside global statement views, an administrator can create these superuser-owned views on `yb_global_views_server`:

```sql
SELECT yb_create_global_view('public', 'pg_stat_statements_info');
SELECT yb_create_global_view('public', 'pg_settings');
```

### Releases before 2026.1

Culprit is tested on every release that its maker still [maintains](https://docs.yugabyte.com/stable/releases/ybdb-releases/): 2025.2 and 2026.1. Three things differ on 2025.2:

- It has no views of the whole cluster. Culprit reads the node that you connect to, and says that nobody can switch the others on.
- It has no function that names the node. Culprit takes the name from the node's own session history or from the entry of `yb_servers()` with the address and port of this server. If neither shows it, Culprit says so and never guesses. With the connection manager and in Kubernetes only the history shows it, so a node that nobody has used for an hour has no name at first. Without it nobody can end a session there. So when you look at the sessions of such a node, Culprit waits there once for a second and a half, and the node's sample of that wait has the name.
- It keeps no plans until an administrator switches that on. This counts for every session that starts afterwards:

```sql
ALTER ROLE ALL SET yb_pg_stat_plans_track='all';
```

On every release, a node that starts again without its data gets a new name, for example after its disk was replaced. For Culprit it's a new node then, so nothing is compared with the old one.

The [collector guide](../collector.md) lists the reads that a schedule may start on each release.

**Important `yb_pg_stat_plans` privilege guard**: On verified YugabyteDB **2026.1.2.0-b137**, reading `yb_pg_stat_plans` without an **effective** (inherited) `pg_read_all_stats` or superuser privilege crashes that YSQL backend inside `yb_pg_stat_plans_get_all_entries`. Culprit checks effective privileges before touching the plan cache and skips it cleanly when unprivileged.

## Workload and plans

| Capability | YugabyteDB source and behavior |
|---|---|
| Statement workload | Database-filtered `pg_stat_statements` aggregated by query identity (up to 8 MiB streamed without full latency-histogram expansion) |
| DocDB native costs | Statement retries and scanned/returned rows where reported. RPC instrumentation supplies request counts and YSQL storage wait time. DocDB instrumentation supplies RocksDB traversal counts and storage execution times. Each optional instrument is checked across the contributing nodes. Archived statement work distinguishes total retry attempts, conflict retries and read restarts for the original node, role and statement. |
| Automatic & retained plans | Safe generic YSQL `EXPLAIN` estimates plus retained [Query Plan Management (`yb_pg_stat_plans`)](https://docs.yugabyte.com/stable/launch-and-manage/monitor-and-alert/query-tuning/query-plan-manage/) JSON trees, execution counts and first/last-use timestamps |
| Measured `DIST` plans | Explicit `EXPLAIN (ANALYZE, DIST, VERBOSE, FORMAT JSON)` inside a rolled-back transaction, normalizing per-loop `DIST` RPC and storage metrics |
| Virtual indexes (`hypopg`) | `culprit explain shop --sql '...' --with-index 'CREATE INDEX ON public.orders (customer_id ASC)'` on a direct YSQL backend; resets `hypopg` and closes the session afterward |
| Plan import | Automatically recognizes YugabyteDB `DIST` / storage markers in JSON plans in Studio, CLI and [explain.culpritsql.com](https://explain.culpritsql.com) |

Retained `yb_pg_stat_plans` entries keep their own independent cache lifetime and reset epoch (tagged Culprit queries opt out of QPM tracking). Selected cached plan bodies are embedded into saved `.culprit` scans so they remain inspectable offline even after cache eviction.

## Live activity and waits

| Capability | YugabyteDB source and behavior |
|---|---|
| Live sessions & locks | Current-database sessions paired with `yb_lock_status` contention evidence (capped at 1,000 sessions / 2,000 waits); session IDs are node-qualified (`<32-hex-node-uuid>/<pid>/<backend_start>`) |
| Who waits for whom | When a transaction or a write has lasted a second, the collector's poll asks `yb_lock_status` for the waits of the whole cluster (needs `yb_db_admin`). It names the session that holds the lock, counts everybody who waits for it, and opens one incident for all of them |
| Recorded activity (ASH) | Reads [native Active Session History](https://docs.yugabyte.com/stable/launch-and-manage/monitor-and-alert/active-session-history-monitor/) inverse-sampling weights, wait components, observation nodes and query IDs (up to 10,000 samples / 8 MiB) |
| Requests that waited long | Every five minutes, the collector looks for requests that waited five seconds or longer, in the samples that the node keeps of its sessions and of the calls to its storage. Slow storage opens one incident for each node if at least one request waited that long for it during 30 of the last 300 seconds. Requests that waited 30 seconds for rows of another transaction open one if no poll already follows that lock. Both name the requests with their statement IDs and times |
| Unexpected terminations | Reads [`yb_terminated_queries`](https://docs.yugabyte.com/stable/explore/observability/yb-pg-stat-get-queries/) for backend crashes (`SIGKILL` / `SIGSEGV`) and temp-file limit aborts (up to 1,000 rows, 10s deadline; SQL/PIDs omitted). The check `terminated-queries` names the query, the nodes and the last time. For a kill it adds how much memory the node had left when it was last read, and how long before or after the kill that was. A crash or a kill counts at once, the temp-file limit from five times. The view doesn't record the user |
| Who worked on a node | `yugabyte.node-work` (collector): Asked by an incident about slow storage or about a process that was killed. One statement reads the samples that the node keeps of its calls and sessions, only for the minutes of the incident, and names up to 16 logins with their database, application, host, session, statement and share. If the slow node isn't the one that Culprit reads, this one passes the question on, with the optional right above. It needs `pg_read_all_stats` |
| Shared node resources | Calls `yb_servers_metrics()` (when granted `yb_db_admin`) for per-node CPU user/system fractions, host RAM and TServer root memory-tracker soft/hard limits. A period of the archive says when each node had the least memory left, when its CPU was busiest and when YB-TServer came closest to its own limit, each with the time of that read. It also says how often a node gave no numbers, and why a read found out nothing. An incident shows the read closest to its beginning, up to five minutes before or after: up to three nodes with the least left, each with the time of that read. It never names the nodes as the cause, because the read doesn't show who used the memory or the CPU. `culprit collect evidence analyze --config FILE --range SHA256 --analysis node-resources` shows the nodes of one saved read |
| Live command progress | Tracks [index backfill](https://docs.yugabyte.com/stable/explore/ysql-language-features/indexes-constraints/index-backfill/) rows, `ANALYZE` phases and active `IN PROGRESS` `COPY` counters after verifying current SQL and backend identity |

- **Waiting without a transaction**: A statement that changes a single row can run without a transaction, so `yb_lock_status` counts it and can't name it. The session history of the node that leads this part of the table says which session waits there. If everybody who waits there waits for the same transaction, Culprit names it as the blocker and says that this is concluded. If the view and the history are more than two seconds apart or don't agree, the blocker stays unknown.
- **"At least" counts the cluster, names come from one node**: Each node records only waits in the parts of the tables that it leads, and lists only its own sessions. So an incident can count more waiting requests than it names. A blocker on another node is shown with its transaction and that node. YugabyteDB has views over all nodes behind `yb_enable_global_views`, which is off by default. A superuser can turn it on, and from 2026.1.2 on a login with the optional right above can do it for its own session.
- **Why a request waited**: A session's own samples can't say it. They look the same for a slow disk, for a row that another transaction holds, and for healthy work: a scan of a large table, or a statement that calls a function or a trigger for each of its rows. The samples of its calls can, but each node only has those of its own storage. So if a request waited for data of another node, Culprit asks the other nodes once, and only if the login may turn on `yb_enable_global_views` for its own session. In a cluster of up to six nodes, each of the others gets a question of its own, and in a larger one several share a question. What the others saw counts, even if one of them gives no answer. The incident names that node, when it was asked and how long it had for its answer. It doesn't say that the node is down, because it can also just be busy. If no other node saw the reason, both stay possible, and the report says that only the silent node can know it. If there was no time left to ask some nodes, it names those too. Without an answer in two reads in a row, the next read leaves this node out, and the one after it asks it again. A node that doesn't even say how busy it is gets no question in that read.
- **Which node is slow**: The incident names the node whose storage is slow, and not the one with the session. It ends with the first complete read that shows no such wait in its five minutes, so five to ten minutes after the storage is fast again.
- **What slow storage means here**: A call waited until its changes were stored on the disk and on most of the copies, or until the changes before it were. A disk that is only slow to read isn't recognized, because a healthy scan of very many blocks shows the same samples.
- **Who kept the storage busy**: An incident about slow storage asks the node whose calls its storage had, in the last minute of the wait at most. Somebody is named as likely having had a part only with at least a tenth of what the busiest one did, with three calls or more, and with one call every two seconds. The answer has the share, for example 71% of the calls, and says so if some of them went to the same tablets as those of the request that waited. Requests that waited for the storage themselves don't count as work. If nobody did much, the incident says that: the disk can also be busy with the node's own work, such as compactions, or with something else on that machine.
- **What used the memory when a process was killed**: Each sample says how much memory its process had. So the incident names the largest of the other processes in the 30 seconds before the end, and how much the killed one had itself. A crash has a cause of its own, so nobody is named there.
- **Names in the answer**: A sample has the login, the database and the address of the client. The application stands only in the list of sessions of the node that has the session, so it's unknown if the session is gone or on a node that wasn't asked. The answer says which of the two it was.
- **A slow node that Culprit doesn't read**: With the optional right to turn on `yb_enable_global_views`, from 2026.1.2 on, Culprit asks for the samples of the slow node through the node that it reads. Only the slow node gets this question. One over all nodes needed more than the 1.5 seconds that a statement has. The names of the applications come from the slow node and from up to three others, those whose sessions did the most on it. Without the right or on an older release, such a wait opens no incident here, so each node needs a target of its own. Who used the memory when a process was killed is known only to that node itself.
- **What stays without an incident**: A request that waits for a slow disk of another node, if Culprit can't ask all nodes. In the samples of its own session it looks like healthy work. An `INSERT` whose function changed one row for each of its own showed the same wait for 49 seconds without a break, on a node with a fast disk. So the report only shows the request, says that the reason isn't known, and names what is missing. The right to turn on `yb_enable_global_views` closes this gap from 2026.1.2 on. Before that release, only a target on each node does. If a row is held, `yb_db_admin` shows by whom on every release.
- **A node that starts to hang**: For up to one and a half minutes, YugabyteDB's lock view waits for that node. A poll gives it one second, and after two polls without an answer it asks again after five minutes. So a new lock wait can show up to five minutes late in that time. An incident that is already open stays open.
- **One incident for one wait**: The samples of the session history show the same waits for rows as the poll. If an incident of the poll already follows the lock that a sampled request waits for, the samples open no second one. If they came first, their incident says which one follows the lock, with the next read of the samples. It takes the same process of the same node in a poll between the first and the last of the samples. If the server only counted a waiter, that is assumed for a statement that writes a single row, and only while the poll has as many unexplained waiters as the server counted. Without `yb_db_admin` the samples stay the only sign. They open their own incident for the rows that this node stores, and it can't name who holds them. If the rows are on another node, one of the two optional rights above makes the wait visible.
- **Which statement took the lock**: If the transaction of the session that has the lock began together with its query, that query took it, and Culprit calls it responsible. The rule and its limits are [those of PostgreSQL](postgres.md). Nothing is concluded if somebody waits for an advisory lock.
- **A session with two transactions**: A session that holds an advisory lock for as long as it is connected has a second transaction for it, and `pg_stat_activity` shows only one of the two. If somebody waits for the other one, Culprit shows the transaction and says that no session of the node shows it as its own.
- **ASH weight discipline**: ASH weights measure sampled active task presence—not elapsed query duration, exclusive wait share or host CPU %.
- **SQL of the counted statements**: The collector learns it from the sessions, as [for PostgreSQL](../collector.md), on servers that are built on PostgreSQL 14 or later. A poll that has to ask who waits for whom leaves that question to the next one. All nodes give a statement the same ID, so its SQL can come from a session of another node. The counters stay those of one node.
- **Request attribution** uses the native root request and originating node identifiers when the local ASH source exposes both. A release that doesn't has no answer to why a request waited, and the report says so.
- **Distributed deadlocks and failed statements**: Live `yb_lock_status` shows active lock waits. Once the node has ended a deadlock, only the YSQL log of that node shows it, and so it is with a statement that failed. The collector [reads this log](../collector.md#scheduled-yugabytedb-log-pickup) if you name its folder, and `culprit logs <file> --input-format yugabyte-json` reads a file of it once. An incident names the session that the node ended, with its statement, and the IDs of the other transactions, because the log has nothing else about them. The collector saves the counter `deadlocks` of `pg_stat_database` for each node, but no check reads it: it is no proof of a distributed deadlock, nor of its absence.

## Schema and indexes

Catalog inspection covers tables, logical row estimates, columns, defaults, foreign keys, secondary indexes, **HASH vs ASC/DESC range key columns**, **tablet counts** and **colocation** metadata.

- **DocDB-aware index advice & `lint-sql`**: Distinguishes `HASH` sharding columns from ordered `ASC` / `DESC` range prefixes when detecting redundant indexes, covering lookups and schema drift. Repair scripts wait for active index backfills before touching invalid indexes, and `culprit lint-sql` validates YSQL migrations offline.
- **Unvalidated constraints**: Flags `NOT VALID` `CHECK` and foreign-key constraints on existing data with version-appropriate validation guidance.
- **Cluster-safe unused-index rules**: Culprit never judges an index from a `NULL` global reset date: every contributing node must prove at least 7 days of continuous counter history. A finding says which nodes it is about and offers no statement, because a node that left the cluster took its counts with it.

## Limits and evidence

| Boundary | How Culprit handles it on YugabyteDB |
|---|---|
| No PostgreSQL heap myths | Heap bloat, buffer hit ratios, dead tuples, HOT updates, autovacuum, XID/MultiXact wraparound and `ALTER SYSTEM` heap GUCs are disabled by design; `shared_buffers` isn't listed among the settings, because no table's data goes through these buffers; database tuning suggestions are restricted to the 5 supported `ALTER DATABASE` YSQL settings |
| Sequence exhaustion | `pg_sequences.last_value` returns `NULL` in YSQL rather than reading DocDB sequence slabs, and Culprit never calls `nextval()`; sequence headroom stays unknown rather than guessed |
| Plan capture budgets | Capped at `20s` and `8 MiB` across estimated and retained `yb_pg_stat_plans` bodies (`--plans 0` skips bodies); uncalibrated YSQL optimizer costs never trigger findings without measured work |
| Statements that the server repeats | If the schema, a permission or the statistics of a table change while a `SELECT`, `INSERT`, `UPDATE` or `DELETE` runs and the statement then fails, YugabyteDB can run it once more by itself, with a whole new time limit. It does that also after a time limit or a request to stop. So Culprit sends a `SET` in front of its own reads, in the same message. It sets what the session already has, and the server then repeats nothing: the time limit holds, and a request to stop ends the read. If a table is dropped while a scan asks for its size, Culprit sends that read once more itself. Nothing goes in front of a statement that you run. A query of yours runs in a read-only transaction, where the server repeats nothing. It can repeat a change of yours, as it does for every client, after it has rolled back the first run. Culprit stops that one second after the time limit, and tells you how the last run ended |
| A new schema after an error | After an error, a node is ready for the next statement only once it knows the newest catalog. In a cluster it hears of a change on another node up to a second later. Culprit waits up to two seconds for that and goes on in the same session. The statement itself has ended by then, so nothing is stopped |
| One address for several nodes | Each node has settings of its own, so the collector compares the settings only between two captures of the same node. If the address of a connection leads to another node each time, a change shows up only when two captures in a row come from the same one. Give the collector the address of a single node to see every change |
| Multi-node comparisons | Saved-scan deltas (`culprit changes`) require identical contributing node sets and uninterrupted per-node reset timestamps; skipped or restarted nodes mark comparisons partial |
| Background telemetry | `culprit collect` ships **17 dedicated `yugabyte.*` recipes** (workload counters, QPM metadata, ASH, terminations, node resources, DocDB locks and catalog fingerprints) over the owned wire reader. By itself it starts [five of them](../collector.md#configure-and-validate), on every release; the others need a measured approval. See [collector source coverage](../collector.md#other-provider-source-coverage) and [evidence rules](coverage.md) |

## Verification

Verified against a three-node **YugabyteDB 2026.1.2.0-b137** cluster (`15.12-YB-2026.1.2.0-b0`), exercising global-view aggregation, independent node resets, paused/degraded node fault injection and recovery, `yb_db_admin` permission boundaries, `hypopg` virtual indexes and Connection Manager worker refusal.

- Reproducible 3-node cluster & workload suite: [`dev/yugabyte/README.md`](../../dev/yugabyte/README.md)
- Declared YugabyteDB sources: [`culprit-yugabyte-knowledge/src/scan_sources.rs`](../../crates/engines/yugabyte/knowledge/src/scan_sources.rs)
- Verified UI captures: [Dashboard](../screenshots/yugabyte-dashboard.png) · [Recorded ASH activity](../screenshots/yugabyte-activity.png) · [Terminated queries](../screenshots/yugabyte-terminations.png) · [Shared node resources](../screenshots/yugabyte-resources.png) · [DocDB query metrics](../screenshots/yugabyte-queries.png) · [Retained QPM plan history](../screenshots/yugabyte-history.png) · [Hash keys & tablet schema](../screenshots/yugabyte-schema.png)
