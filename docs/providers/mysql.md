# MySQL

[Engine parity](../parity.md)

Culprit inspects self-hosted MySQL (5.7–9.7), Amazon RDS for MySQL, Amazon Aurora MySQL, Azure Database for MySQL Flexible Server and Google Cloud SQL using `performance_schema`, `sys`, `information_schema` and `EXPLAIN`. When `performance_schema` digests are disabled, a readable `mysql.slow_log` table supplies a no-restart workload fallback. [MariaDB](mariadb.md) shares the wire transport with its own dedicated plan, statistics and Galera handling.

## Connecting

Choose **MySQL / MariaDB** in Studio or pass a `mysql://` URL, JDBC / ADO.NET string or host/port on the CLI. Existing profiles from DBeaver, DataGrip or VS Code can be imported via `culprit conn import`.

```sh
# Standard MySQL connection (remote TLS defaults to VERIFY_IDENTITY)
culprit conn add shop --env prod --url 'mysql://culprit_reader@db.example.com:3306/shop'

# Amazon RDS / Aurora MySQL with AWS IAM authentication token
culprit conn add shop-rds --env prod --auth aws-iam --url 'mysql://culprit_reader@shop.cluster-xyz.us-east-1.rds.amazonaws.com:3306/shop'

# Azure Database for MySQL Flexible Server with Microsoft Entra ID
culprit conn add shop-az --env prod --auth entra --url 'mysql://culprit_reader@shop.mysql.database.azure.com:3306/shop'

# Private instance through an SSH jump host
culprit conn add shop-priv --env prod --ssh ubuntu@bastion.example.com --url 'mysql://culprit_reader@10.0.5.21:3306/shop'
```

Passwords remain in the OS keychain; AWS IAM (`--auth aws-iam`) and Entra ID (`--auth entra`) generate short-lived tokens automatically. Cloud posture checks inspect RDS/Azure configuration and unencrypted client connections (`performance_schema.session_status` / threads) where readable.

## Permissions and setup

Grant read-only monitoring privileges (`PROCESS` plus `SELECT` on `performance_schema`, `sys` and the target schema):

```sql
CREATE USER 'culprit_reader'@'%' IDENTIFIED BY '<strong-password>';
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'culprit_reader'@'%';
GRANT SELECT ON performance_schema.* TO 'culprit_reader'@'%';
GRANT SELECT ON sys.* TO 'culprit_reader'@'%';
GRANT SELECT ON `shop`.* TO 'culprit_reader'@'%';

-- Optional: if using table-based slow query log fallback when performance_schema is off
GRANT SELECT ON mysql.slow_log TO 'culprit_reader'@'%';

-- Optional, MySQL 8.0 and later: if applications use XA, the name of a prepared transaction that blocks others
GRANT XA_RECOVER_ADMIN ON *.* TO 'culprit_reader'@'%';

-- Optional: when InnoDB last counted the rows of each table, and how many pages each index has
GRANT SELECT ON mysql.innodb_table_stats TO 'culprit_reader'@'%';
GRANT SELECT ON mysql.innodb_index_stats TO 'culprit_reader'@'%';

-- Optional: the triggers and the scheduled events of the schema
GRANT TRIGGER, EVENT ON `shop`.* TO 'culprit_reader'@'%';

-- Optional, MySQL 8.0.20 and later: the procedures and functions of the schema
GRANT SHOW_ROUTINE ON *.* TO 'culprit_reader'@'%';
```

`SELECT` on a schema doesn't show its triggers, events and procedures: the server leaves them out without an error. Culprit asks for the login's rights once for each connection. If one is missing, the report says that the list can be incomplete and names the right. Only `SHOW_ROUTINE` does nothing but show. `TRIGGER` and `EVENT` also let the login create and drop triggers and events, which Culprit never does. Leave out these two if nobody may have that right. MySQL 5.7 shows its procedures to a login with `SELECT` on `mysql.proc`.

To recover full SQL samples on older setups where digest sample columns are absent or empty, ensure statement-history consumers are enabled:

```sql
UPDATE performance_schema.setup_consumers
SET ENABLED = 'YES'
WHERE NAME IN ('events_statements_current', 'events_statements_history', 'events_statements_history_long');
```

Culprit never modifies `setup_consumers`, `setup_instruments` or global variables itself; when MySQL 8.0+ configuration changes are recommended, Culprit surfaces `SET PERSIST` statements for an operator to review.

## Workload and plans

| Capability | MySQL source and behavior |
|---|---|
| Statement statistics | `performance_schema.events_statements_summary_by_digest` (counts, timers, rows, tmp tables, sort passes, index/no-index scans), or grouped runs from `mysql.slow_log` |
| Period comparison | Saved-scan deltas across digest snapshots (`culprit changes`), or native run timestamps when reading `mysql.slow_log` |
| Captured SQL samples | Digest `QUERY_SAMPLE_TEXT` on MySQL 8.0.3+, falling back to statement-history consumers or `slow_log` samples |
| Estimated & measured plans | `EXPLAIN FORMAT=JSON` in both of its forms, version 1 and version 2, and `FORMAT=TREE`. Culprit asks for version 1, because version 2 has no plan for an `UPDATE` on MySQL 9.7. It reads version 2 in a plan that you paste, and where a session uses the hypergraph optimizer, which writes no other form. Measured runs use `EXPLAIN ANALYZE` on MySQL 8.0.18+ inside a rolled-back read-only transaction |
| Plan import | Renders JSON and `EXPLAIN ANALYZE` tree plans in Studio, CLI and [explain.culpritsql.com](https://explain.culpritsql.com) |
| Runtime spread & tails | Digest min/avg/max plus MySQL 8.0.19+ per-digest latency histograms (`events_statements_histogram_by_digest`) |

MySQL 9.7 counts what an application prepares as well: the preparing, each run and the forgetting of a statement, each as a digest of its own. MySQL 8.4 and MariaDB count nothing of it, so after an upgrade a workload shows statements that were always there. Culprit shows each run as the statement that it is. Its digest differs from that of the same statement sent as text, so both have a row. The server keeps no value of a prepared statement, so a read among them gets its plan from a run in the slow log table, if there is one. MySQL shows no plan of it while it runs.

Before 9.7 MySQL counts such a run without saying of which statement, and so does MariaDB. Culprit says how many of them clients ran and how much of the time of all statements they took: in a scan since the server began to count, and in the collector's reports since the read before. In a scan, no check then says that a statement has stopped, because the application can have prepared it since. Culprit prepares its own reads, so the runs of its own login don't count. The one exception is a MariaDB that knows more than 200 logins, where leaving them out would take too long.

While such a statement runs, only the server's list of sessions has its text. An incident takes it from there, for the request that waits or runs long as well as for the one in its way. MySQL writes the values into that text, and Culprit hides them like in every other. MySQL keeps only the first 1,024 bytes there. Of a longer statement, Culprit shows the beginning and marks it as cut. The same holds for a statement that was sent as text and is longer than `performance_schema_max_sql_text_length`. On MariaDB the login needs PROCESS for the text, which it also needs for the rest of an incident. Before 9.7 and on MariaDB two cases stay without a text: a session that runs nothing, because the server doesn't say which prepared statement it ran last, and a procedure that was called this way, because the list has the statement inside it.

Digest quantiles, native latency histograms and `slow_log` samples keep their own independent sample counts and reset epochs. Internal temporary table counts, on-disk temporary table counts and sort-merge passes are projected directly from the digest summary without guessing spilled byte volumes or sizing `tmp_table_size`.

`mysql.slow_log` has each run by the clock of the session that ran it. Culprit converts it by the server's `time_zone`, so a run of a session that chose another zone is off by the difference.

In the hour that repeats when clocks go back, a local time of the server doesn't name one moment. The age of a transaction that began in that hour is unknown, and a run in the slow log can be off by an hour.

For a long-running request, the automatic follow-up checks the current stage's thread and parent statement event.
A native disk temporary-table copy or conversion stage reports its elapsed time when the instrument is timed.
The timer covers that stage, including CPU and waits. The digest counters alone provide counts. [MySQL stage timing](https://dev.mysql.com/doc/refman/8.4/en/performance-schema-events-stages-current-table.html) · [MariaDB native stages](https://mariadb.com/docs/server/ha-and-performance/optimization-and-tuning/buffers-caches-and-threads/thread-states/general-thread-states)


## Live activity and waits

Live combines `PROCESSLIST`, `information_schema.INNODB_TRX` and lock-wait views (`performance_schema.data_lock_waits` on MySQL 8.0+, `INNODB_LOCK_WAITS` on 5.7 and MariaDB) with `performance_schema.metadata_locks`, the server's list of locks on tables, on schemas and routines, on names for `GET_LOCK` and on the whole server.

Who has a row that others wait for comes from the transaction that has it (`INNODB_TRX`). MySQL 8.0 and later also list a thread beside each lock, and that's the one that made the entry: for a row that somebody just inserted, it's the first session that waits. If the server doesn't say whose a lock is, Culprit says so and answers the rest.

An incident's question on MySQL 8.0 and later asks the list of the locks first, because that one is always new and whole. The granted lock says which transaction has the row, and that transaction's lock on the table says which session works in it, because no other session makes that lock. Culprit uses it only if the session's current transaction began before the lock. For a transaction that was prepared for a two-phase commit, it names no session. So the answer names whoever has the row also if `INNODB_TRX` lacks it. It then says how many of those who wait are in that list, for example "364 of at least 1,002", and that the time since when somebody waits can be missing.

InnoDB answers `INNODB_TRX`, `INNODB_LOCKS` and `INNODB_LOCK_WAITS` from one copy, and makes a new one only when nobody has read any of them for 100 ms. MariaDB and MySQL 5.7 have no other list of the locks on rows. When an incident asks there who has a row, Culprit therefore looks, sends nothing for 110 ms and looks again. Only if both looks agree does it call the chain complete. The connection holds no transaction and no lock meanwhile, and the time counts toward the 5 seconds of the question. If Culprit's own reads of the server leave no such pause within a second, the chain isn't called complete.

Each session of Culprit sets the variable `@culprit_session`. A scan counts the sessions that have it (`performance_schema.user_variables_by_thread`), so Culprit's own connections don't count as those of the applications, also over an encrypted connection and while they do nothing. The variable only counts. A session of yours that sets it is still shown and named like any other. Where the server or the login's rights don't show the variable, only those of Culprit's connections count that run a statement, and the scan says so.

Another tool that reads one of these lists more often than every 100 ms keeps the copy as it is for everybody. On MariaDB and MySQL 5.7, a transaction or a wait that began since is then missing in the poll, the live view and a scan, and one that has ended stays in them. MySQL 8 lists who waits for whom without that copy, so there the live view and a scan still show everybody who waits. If the copy doesn't have the other transaction, they say that the owner isn't known.

A transaction that was prepared for a two-phase commit (`XA PREPARE`) keeps its locks without a session, also after its client left and after a restart. Culprit names it as a prepared transaction, and by its XID if `XA RECOVER` lists only one and the login may read it. Only `XA COMMIT` or `XA ROLLBACK` ends it.

`metadata_locks` says who has a lock and who waits, but not who waits for whom. Culprit works it out with rules that were tried on MySQL 5.7, 8.0 and 8.4 and on MariaDB 10.6, 10.11 and 11.8. A request can wait for a session that has the table, or stay behind another request that came first: when an open transaction has a table and an `ALTER TABLE` waits for it, every later `SELECT` waits behind the `ALTER`. The answer then names the `ALTER` in front and the transaction at the head. MySQL 5.7 and MariaDB list a lock as the session first asked for it, also after an `ALTER` made it stronger. If only one session in the list can be in the way, Culprit names it as likely, not as certain: the list has only the locks that somebody took since the instrument `wait/lock/metadata/sql/mdl` was turned on, and MySQL 5.7 and MariaDB start with it off. With it off, the live view, a scan and an incident say what stays unknown, the statement that turns it on without a restart and the line for the configuration. Culprit never turns it on by itself. A lock that somebody took before stays invisible until it's released. Turn it on in the server's configuration (`performance_schema_instrument='wait/lock/metadata/sql/mdl=ON'`) and no lock is missing after the next start. If several sessions can be in the way, or none in the list, Culprit says so. A backup is named the same way: after `FLUSH TABLES WITH READ LOCK` every write and every `COMMIT` waits, and after `LOCK INSTANCE FOR BACKUP` or MariaDB's `BACKUP STAGE BLOCK_DDL` every schema change does. The name of a `GET_LOCK` lock isn't shown, because an application makes it up.

If the list doesn't show who has the lock that a session waits for in `GET_LOCK()`, the live view and an incident ask the server with `IS_USED_LOCK()`. The list can be off, or somebody turned it on after the lock was taken. That needs no right and works without the Performance Schema. The name of the lock comes from the statement that waits, and goes to the server as a parameter. The session that has the lock is certain if the statement can wait for no other lock and still waits afterwards. Otherwise it's named as likely. If the statement doesn't say the name, for example because it's in a variable, the live view says that nobody could be named, and an incident names the last session that is known. Whoever waits in `GET_LOCK()` is never called the head of a chain.

After `FLUSH TABLES` on MySQL, and on 5.7 also after `ANALYZE TABLE`, whoever opens a table again waits until everybody has closed it who had it open ("Waiting for table flush"). The server has no list of that. Culprit works it out from `performance_schema.table_handles` and names who has the table open, for example a long `SELECT`. It doesn't name the `FLUSH` in front of the others: if somebody ends the `FLUSH`, they still wait. MariaDB lets everybody go on.

`python3 dev/mysql/table-lock-trials.py <image> <name>` tries the rules on another release.

The collector's poll reads `INNODB_TRX` as well, because the process list calls a session that waits for a row "updating". Without `PROCESS` the server refuses that list: the poll goes on, but it can't tell who waits for a row or who has a transaction open, and says so.

Only `information_schema.PROCESSLIST` says that a request waits until its client takes the rows ("Sending to client" on MySQL, "Writing to net" on MariaDB). `performance_schema.threads`, which the poll reads, and `performance_schema.processlist` of MySQL 8 don't have this state. The server looks at each of its sessions to make that list, so the poll reads it only if a request has run for 50 seconds and doesn't wait for anything else. The same question brings how many rows each of those who wait has sent, and what its application calls itself (`performance_schema.session_connect_attrs`). If the server refuses the names, the poll says so and asks again without them.

Culprit asks `SHOW GRANTS` once per connection what its login may do. Rights that a role gives count if the role is active, and a new connection starts with the default roles of its login. So after `GRANT monitoring TO 'culprit_reader'@'%'`, also run `SET DEFAULT ROLE monitoring TO 'culprit_reader'@'%'`. If the server doesn't answer, Culprit says that nobody knows whether it sees all sessions.

InnoDB renews `INNODB_TRX` only after nobody has read it for 100 ms, so another tool that reads it all the time keeps it old. MySQL 8.0 and later also count at every moment how many wait for a row. If that is more than the list has, the poll asks up to 20 requests that have run for at least a second, each by its own thread, whether they wait. Before MySQL 8.3, the count can stay too high for good. After three polls in vain, only every tenth poll asks about the same difference.

The list also ends at 16 MiB. It has every waiter together with everybody ahead of them, so one long queue for a row fills it: with 1,000 waiters, MySQL 8.0 listed 364 of them. The answer then says how many are missing.

**On MariaDB and MySQL 5.7, making the list stops everybody else.** While the server puts it together, no other session can change a row, not even one of another table. With 1,000 sessions waiting for one row, that took 2 to 7 seconds on MariaDB 10.6 and 11.8 and on MySQL 5.7, and neither a time limit nor a `LIMIT` ends it earlier. The same goes for `INNODB_LOCKS` and `INNODB_LOCK_WAITS`, which belong to the same copy. MySQL 8.0 and later need 6 to 12 ms for it.

So on those servers, every statement of Culprit that reads one of these lists has a condition of its own: it reads the list only while at most 200 sessions of the server wait for a row. The server looks at its counters first (`Innodb_row_lock_current_waits`, and `Threads_running` because that counter can stay too high), so a long queue costs it a few milliseconds and no copy is made. Culprit then says that it did without the list, and doesn't say that nobody waits: the poll is incomplete and ends no incident. Live takes who waits from the status text, as described next, or has a note. The scan reads only the oldest open transaction from the list, and it has a note then.

A long queue still opens an incident. The poll reads `SHOW ENGINE INNODB STATUS` in place of the list. Its text says who waits, for how long and for which row, and InnoDB makes it without a copy. If only one other transaction has locks on rows, that's the one that everybody waits for. MySQL 5.7 leaves out transactions that only read, so there it's the likely one. The text also has statements and values of the application. Culprit takes the numbers and the names of tables and indexes from it and keeps nothing else, not even in an error. If the text can't be read, the incident says how many wait and why nobody knows who has the row. If it doesn't come within the time limit, the next 20 polls do without it. As soon as at most 200 wait, the same incident goes on with the names from the list.

**One queue is one incident.** Everybody who waits behind the same session belongs to one incident, however many they are. For that, the poll asks last who has the row, if somebody has waited for a second or at least five sessions wait. On MariaDB and MySQL 5.7, one statement answers for everybody. On MySQL 8, it answers for everybody who is behind the same locks as the ten who waited longest, and a second one asks for up to 50 of the rest. If the answer is late or refused, the poll keeps what it has. Then those who wait for the same row belong together, and the holder's name comes with a later poll. Somebody can also wait only because another request came first, such as a reader behind a writer who waits for a shared lock to end. Then the answer names the writer for the reader and says that the writer waits, too. All of them belong to the incident of the one who has the row.

The same goes for a table. If somebody left a transaction open, an `ALTER TABLE` waits for it, and everybody who comes later waits for the `ALTER`. All of them are one incident, that of whoever has the transaction open. It says what that session ran last, and how many of the others waited behind the `ALTER`. One statement of the poll answers this for everybody, also only if somebody has waited for a second or at least five sessions wait. MySQL 5.7 and MariaDB start with that list off, and whoever waited before somebody turned it on is never in it. Those who wait in the same state, such as `Waiting for table metadata lock`, are then one incident. It says how many wait, that they can wait for more than one table, and how to turn the list on, and it names nobody. Once the list shows who the others wait for, the same incident goes on and names them.

Live shows in which order up to 100 sessions wait. MySQL 8 lists every waiter together with everybody ahead, so 141 of them are more than the 10,000 rows that an answer has room for. If more than 100 wait, Live asks as the poll does, and each session stands directly behind the one who has the row. If InnoDB's list of the transactions was full, Live takes the sessions that it lacks from the locks on the table.

- **Blocker SQL recovery**: When an idle-in-transaction blocker has an empty `PROCESSLIST` query, Culprit inspects `events_statements_history` to surface the earlier statement holding the lock.
- **The collector's follow-up on a lock wait**: On MySQL and MariaDB it first reads who waits for whom and checks that answer. One last query then brings the SQL of the other sessions. For one that runs nothing it's the last statement, with its start and how long it took. That's context: any statement of its transaction can have taken the lock. If the last query runs out of time or is refused, the incident says which and why, and keeps the rest.
- **Which statement took the lock**: On MySQL and MariaDB, Culprit never says for certain which statement of a transaction has the row. MariaDB and MySQL 5.7 don't record it. MySQL 8 keeps an event beside each lock (`performance_schema.data_locks.EVENT_ID`), which leads to the last statement that began before the lock was written down. But InnoDB writes one record for all rows of a page that a transaction locks in the same way, so a later statement can have added the row to it. And a row that the transaction itself inserted gets its record only later, so the statement that the event names can come after the one that has the lock.
- **Waits for metadata locks since the start**: `metadata-lock-waits` reports a server whose sessions waited a minute an hour or more for metadata locks, on average since it started. A scan and the collector's `operational` capture take the time from `events_waits_summary_global_by_event_name`. The counter doesn't say what was waited for, and `GET_LOCK` waits there too, so it stays a Low finding. If the instrument `wait/lock/metadata/sql/mdl` is off, as MySQL 5.7 ships it, Culprit says that it couldn't judge.
- **Live plan & stage progress**: Uses `EXPLAIN FOR CONNECTION <id>` (MariaDB 10.9 and later: `SHOW ANALYZE FOR <id>`) and `performance_schema` stage instruments where enabled. An `ALTER TABLE` has no plan, and neither has a statement that waits for a table. MySQL shows the plan of another login's statement only to a login with every global right, whatever `PROCESS` allows, or to one with the same user name. On MariaDB `PROCESS` is enough, but there the session itself writes the plan of its statement. While it waits for a row or in `GET_LOCK()` it doesn't do that, so Culprit doesn't ask then, and the plan is missing until the wait is over. Without a plan the time, the stage and the rows examined stay, and the answer says why. Don't grant more rights for it. Outside `prod`, Studio exposes both `KILL QUERY` (cancel) and `KILL` (terminate).
- **Lock timers & deadlocks**: Digest `SUM_LOCK_TIME` (exported in exact picoseconds for Fleet, displayed in milliseconds in scans) reflects MySQL 8.0.28+'s corrected row + table lock accounting without claiming historical parity on 5.7. InnoDB exposes the latest detected deadlock (`SHOW ENGINE INNODB STATUS`), which Culprit parses into a participant lock graph without claiming complete incident retention.

### Opt-in diagnostic & replication readers

To keep routine scans lightweight, deeper `performance_schema` and cluster inspections run only when explicitly requested via `culprit scan <conn> <flag>` or `culprit collect once <conn> --collection <recipe>`:

| Opt-in reader | Flag / collector recipe | Supported versions & safety bounds |
|---|---|---|
| Tracked session memory | `--session-memory` / `session-memory` | **MySQL 8.0.31+**: Reads current & high-water `TOTAL_MEMORY_ALLOC` / `CONTROLLED_MEMORY` from `performance_schema.threads` via in-memory thread join (never touching `sys.processlist`); 24-query, 2s/10s, 8 MiB cap |
| Retained error log | `--collect-native-failures` / `native-failures` | **MySQL 8.0.22+**: Reads up to 128 structured rows from `performance_schema.error_log` (UTC timestamp, error code, priority, subsystem), first the newest one of each error, while omitting the free-form `DATA` column so user literals never leak; 2s/10s cap |
| Event Scheduler catalog | `--collect-native-failures` / `mysql.jobs` | **MySQL 5.7+**: Reads up to 128 visible `information_schema.EVENTS` schedules/statuses (omitting event SQL bodies and definers); 2s/10s, 512 KiB cap |
| Group Replication | `mysql.group-replication` (collector) | **MySQL 5.7.17+**: Captures `replication_group_members` and `replication_group_member_stats` (certification/applier queues, conflicts, member roles). From 8.0 on, it runs by itself every five minutes on each server in the inventory, and ends after three short statements if the server has no group; at most 23 phases, 1s/5s, 128 rows/table cap |
| Log about a missing group member | `mysql.group-member-log` (collector) | **MySQL 8.0.22+**: Asked by an incident about a member that is missing from its group. Reads up to 16 entries with the codes `MY-011493`, `MY-011494` and `MY-011499` from `performance_schema.error_log`, only from the time between two lists of the group. Their text is compared with the member's address and never saved; 24 phases, 1s/5s |
| Whose changes a group gives up | `mysql.conflict-losers` (collector) | **MySQL 8.4+, MariaDB 10.11+ and Aurora MySQL 3**: Asked by an incident about write conflicts in Group Replication or Galera. On MySQL it reads up to 8 accounts that got error 3101 since the conflicts began from `performance_schema.events_errors_summary_by_account_by_error`. MariaDB doesn't record that error, so there it reads up to 8 accounts whose `COMMIT` has failed since the server started from `performance_schema.events_statements_summary_by_account_by_event_name`. No server records whose change won, so the incident calls these logins likely and not proven. Needs `performance_schema=ON` and `SELECT` on it; 18 phases, 0.5s/5s |
| Who writes to a replica | `mysql.replica-writers` (collector) | **MySQL 8.4+, MariaDB 10.11+ and Aurora MySQL 3**: Asked by an incident about a replica that stopped with error 1062 or 1032. Reads up to 8 logins that have changed rows on the replica itself from `performance_schema.events_statements_summary_by_user_by_event_name`, and whether `read_only` and `super_read_only` let clients write. The server counts since its start, or since somebody emptied the table, and doesn't say which rows, so the incident calls these logins likely and not proven. Needs `performance_schema=ON` and `SELECT` on it; 20 phases, 0.5s/5s |

Two complete captures can identify transactions originating on the reporting member that the group rolled back. Culprit compares the local rollback counter on the same member, channel and view. A peer can report the same certification conflicts with a delay. The incident keeps both original readings and identifies the member whose local transactions rolled back.

A member in the state `ERROR` or `UNREACHABLE` opens an incident. It names the member by its host and port, as the logs of the servers do. A group takes such a member off its list after a few seconds, and then the incident says that the group runs without it. It is over when that member is `ONLINE` again, or when the group has as many `ONLINE` members as the list had with it. The check `cluster-health` also reports a group with one or two members, if two saved captures in a row show it: such a group stops taking writes, or is gone, when it loses one more.

Most reads come too late to see one of these states: a crashed member is `UNREACHABLE` for some seconds only. So a member that was in a complete list, and is missing from the next two, opens an incident too, if these two are at least four minutes apart. During an upgrade the servers restart one after the other and a different one is missing each time, which opens nothing. With a schedule of your own that reads the list more often than that, only the states above open an incident. The incident names the two reads between which the member left. It doesn't say why, because the lists look the same after a crash and after `STOP GROUP_REPLICATION`. Culprit only believes a server that is `ONLINE` in the group itself and lists somebody besides itself. In a group of two, the list of the one that stays has a single row, so a member that was stopped there opens nothing. A server that names a group and hasn't joined it since its start is listed as `OFFLINE`, which opens no incident either.

Such an incident then asks the server that keeps the list what it logged between these two reads. `MY-011493` says that the member became unreachable, `MY-011494` that it was reachable again, and `MY-011499` that the group took it out. If the group took it out while it was unreachable, the incident says that it became unreachable first. A member that leaves by itself gets `MY-011499` too, so that entry alone proves no crash. MySQL writes them only with `log_error_verbosity` 2 or more, which is its default. Before 8.0.22 there is no such table, and then the incident says that this isn't known.

When a stopped MySQL receiver using GTID auto-positioning reports that its source has purged required transactions, Replication and the archived channel investigation identify the cause and the recovery options. Culprit recognizes the native English diagnostic used by MySQL 5.7 and 8.x in the existing channel status read. Other diagnostics retain the reported thread state and numeric error. Raw error messages and transaction sets stay out of the capture. On the source, the native error-log warning `MY-011809` records that a replica requested purged transactions. [MySQL GTID auto-positioning](https://dev.mysql.com/doc/refman/8.4/en/replication-gtids-auto-positioning.html)

## Schema and indexes

`information_schema`, `performance_schema.table_io_waits_summary_by_index_usage` and `sys` supply tables, columns, foreign keys, auto-increment utilization, column histograms and index usage counters.

- **Reversible `INVISIBLE` index workflow**: On MySQL 8.0+, cleanup advice for eligible unused indexes (after `>= 7` days of continuous counters, never touching primary, unique or foreign-key-backing indexes) recommends making the index `INVISIBLE` first so optimizer impact can be verified with instant rollback before dropping. The `ALTER TABLE ... ALTER INDEX ... INVISIBLE` statement comes with it only when the reads of every server were counted. On MySQL 5.7, Culprit preserves the full `CREATE INDEX` definition first.
- **Online DDL & `lint-sql`**: Both the schema advisor and `culprit lint-sql migrations/ --format sarif` emit `ALGORITHM=INPLACE, LOCK=NONE` where supported and flag table-rebuilding column alterations, missing foreign-key indexes and auto-increment exhaustion risks in CI and VS Code.

## Limits and evidence

A MySQL scan reads the workload, catalog, settings and server statistics sequentially on one main session. When plan collection is enabled, Culprit can hold the main session open while a separate session runs `EXPLAIN` in the selected database. Optional reads of server errors, scheduled events and session memory run one at a time after the main session closes. They stop if Culprit cannot confirm shutdown of the preceding reader.

- **Independent counter resets**: Digest summaries, latency histograms, table I/O summaries and `slow_log` tables reset independently; Culprit verifies counter continuity before computing rates or deltas and never substitutes `0` when an instrument or consumer is disabled.
- **Shared instance metrics**: InnoDB redo-log waits, buffer pool counters and host/cloud metrics retain their instance-wide scope rather than being blamed on a single schema's queries.
- **Background telemetry (`culprit collect`)**: Shares the owned MySQL wire reader with strict statement timeouts, byte budgets and cancellation fencing—exporting exact picosecond counters, catalog fingerprints, persistent blockers and the latest InnoDB deadlock to ADX or ClickHouse without running application SQL. See [collector source coverage](../collector.md#other-provider-source-coverage) and [evidence rules](coverage.md).

## Verification

Verified against **MySQL 5.7.44** and **MySQL 8.4** (saved fixture: MySQL **8.4.11**), covering `performance_schema` digests, latency histograms, MySQL 5.7 lock-view fallbacks, `INVISIBLE` index handling, metadata-lock blocking and InnoDB deadlocks.

- Reproducible Docker fixture & workload: [`dev/mysql/README.md`](../../dev/mysql/README.md)
- Declared MySQL sources: [`culprit-mysql/src/sources.rs`](../../crates/engines/mysql/provider/src/sources.rs)
- Native references: [MySQL 8.4 error-log table](https://dev.mysql.com/doc/refman/8.4/en/performance-schema-error-log-table.html) · [metadata-lock waits](https://dev.mysql.com/doc/refman/8.4/en/sys-schema-table-lock-waits.html)
