# Changelog

Each release's notes are its section below: the release workflow publishes them on GitHub, and the desktop app shows them when it offers the update. A release without a section here isn't drafted.

## 0.7.4

Culprit can now trace an incident to the statement behind it. For example, when a lock blocks several requests, the investigation follows the queue back to the transaction holding the lock. You can see the SQL, the evidence and what to check next in the app or [directly in ADX and ClickHouse](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/warehouse-queries.md#what-is-wrong-here-and-who-is-responsible).

**Collector operators** should [drain the existing collector before changing the warehouse](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md#move-a-collector-to-074). Start 0.7.4 with a fresh storage generation and recovery prefix.

### Incidents

- **Who was responsible?** Investigations distinguish a statement that caused a wait from one that had to wait. If the evidence only suggests a cause, the answer explains why and what remains unknown. Coverage depends on what SQL Server, Azure SQL, PostgreSQL, YugabyteDB, MySQL, MariaDB or ClickHouse recorded. SQLite has no server to identify a lock holder. A scan can still show costly and failed queries from application logs.
- **Findings say it too.** If a finding is about the work of one statement and the server measured that work, the finding calls the statement responsible for this work, in a scan as in what the collector saved. For its run time, a scan also says its share of all recorded run time. The answer doesn't say that others had to wait because of it, unless somebody was seen waiting. A statement that spent most of its time waiting for others, or that is only in question because of its plan, still isn't called responsible.
- **Who used a slow storage.** If data files or the log answer slowly, the finding of a scan names up to three statements that read the most from storage or wrote the most to the log in the same time, on SQL Server and PostgreSQL. The collector's finding does it too: on SQL Server from the query history, on PostgreSQL from the statement counters of all databases of the server that it reads. They had a part in it. Whether one of them is the reason isn't measured, and the finding says so. If the engine doesn't record this for each statement, or if the numbers can be from another time, it names nobody and says why.
- **Who changed the most rows when InnoDB waited.** If the redo-log buffer of a MySQL or MariaDB server was full or InnoDB had no free page, the incident names the statement that changed more than half of the rows in that time, with both numbers. The counters come every five minutes, so the name can follow a few minutes after the incident. It had a part in it. Whether it's the reason isn't measured, and the incident says so.
- **What it cost.** Each answer has the statement's part of the recorded work, with both numbers behind the percentage, for the hour and for the last day.
- **No incident without a reason.** Short waits, single errors and jobs that run at their usual time no longer open one. A wait has to last a second, or five sessions have to wait for the same thing twice in a row. A long request is compared with how long the same work took before. [All limits](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md#when-a-trouble-opens-an-incident)
- **One incident for one cause.** Everybody who waits for the same lock, the same page, or for memory, compiling, a worker or the log rate is in one incident. So are all requests of an application that stopped taking its rows. A lock chain is followed to the session where it begins, also if that session is idle.
- **Table locks and backups of MySQL and MariaDB.** If a session waits for a whole table or for the whole server, Culprit names who has it, for example a `LOCK TABLES`, an open transaction or a backup, and an `ALTER TABLE` that waits in front. After `FLUSH TABLES`, it names who still has the table open. If the server's list can lack a lock, Culprit says that somebody is likely the one. Until now, it often named nobody.
- **Who has a row on MySQL 8.** For a row that somebody has just inserted, MySQL lists the first session that waits as the one that has it, and Culprit believed it. Now the transaction says whose the lock is, and no session is said to wait for itself. With 1,000 sessions in one queue, MySQL 8.0 leaves whoever they wait for out of its list of the transactions. An incident names it all the same, and says how much of the list is missing.
- **Which statement took the lock on PostgreSQL and YugabyteDB.** If the transaction of the session that has the lock began together with its statement, that statement took it, and the incident says so for certain. If several statements were sent at once, it says that one of them did. In an older transaction, the statement is still only a possible one. If the lock was taken inside a function, or on a table that the text doesn't name, the incident explains that too.
- **Prepared transactions.** A transaction that was prepared for a two-phase commit keeps its locks without a session, even after a restart. On MySQL, MariaDB and PostgreSQL, Culprit names the one that others wait for and shows the two commands that end it. If the server can't tell which one it is, the answer says so.
- **Locks of `GET_LOCK()` on MySQL and MariaDB.** If a session waits for a lock that an application made up, Culprit names who has it, also on a server that doesn't list these locks. Such a session is no longer called the head of a chain while it waits itself.
- **Servers that don't record this.** MySQL 5.7 and MariaDB start without the list of table locks, and MariaDB also without `performance_schema`. There the live view, a scan and an incident say what stays unknown, the statement that switches it on now and the lines for the server's configuration. Culprit never switches it on by itself.
- **Deadlocks.** Each one is an incident that shows the statements that waited for each other and their locks. None of them is called responsible, and Culprit says which one the server ended. If the same one happens for the third time in 24 hours, one finding says how often it was and links the incidents.
- **Every maintained release of SQL Server.** The collector now polls SQL Server 2017, 2019 and 2025 by itself too, and every later release. Until now, it only polled SQL Server 2022, Azure SQL Database and Azure SQL Managed Instance.
- **Who fills `tempdb` before SQL Server 2022.** The collector asks how much of `tempdb` each task has on every SQL Server from 2017 on. Until now, it only asked SQL Server 2022 and later and Azure SQL Database, so on older servers and on Azure SQL Managed Instance, an incident about a full `tempdb` never named the task that fills it.
- **What a request does on SQL Server before 2022.** Until now, Culprit only asked SQL Server 2022 and later and Azure SQL Database for the plan and the numbers of a running request, for the counters of a database and for the memory that a memory-optimized table takes. Now it asks every release from 2017 on. It also asks who blocks whom there by itself, so an incident about a lock names the statement that took it.
- **Statements that need much more than usual.** A statement that takes a large part of an hour and at least twice as much as before opens an incident, on SQL Server, PostgreSQL, YugabyteDB, MySQL and MariaDB. The same goes for queries of SQL Server that begin to fail. No poll has to see them.
- **New troubles.** The collector also opens incidents when an elastic pool runs out of memory or workers, when the requests of a single Azure SQL database wait for a worker, when new connections can't get a worker, and when a ClickHouse replica stays read-only for five minutes.
- **Every incident has an end.** What happens once, such as a job that failed, is closed at once and says when it happened. If it happens again within 48 hours, the same incident counts it. A job of SQL Server Agent or TimescaleDB that went well in between and fails again gets a new incident, if its last failure was at least 12 hours ago. Nobody has measured these 12 hours. A job that goes on and off stays one incident with its count. If the server's list of the runs doesn't reach back far enough to show a good run, the incident says so. Something that lasts ends when a complete read shows that it's over. If the server only counts something, such as refused connections, the incident names the two reads between which it happened. If somebody restarts the server, the incidents about its sessions, locks, transactions, workers and memory end with the time of the restart. After a failover of an Azure SQL Hyperscale database they end with the first read of the copy that takes the writes now. This wasn't tried on Azure. What a restart doesn't cure, such as a full disk, a replica that lags or the lock of a prepared transaction, stays open until a read shows that it's better. If no read can show the end, for example because the login lacks a right or because there are more sessions than a poll takes, the incident says why. After an hour without the trouble it ends as "no longer observed" and says that nobody knows whether it's over. The same goes for a server that nobody reads any more because another one answers since a failover, once two planned reads of it are missing too.
- **A database with a new name or address.** An incident goes on when its database gets another name or its server another address. Until now, no later poll of that database could be diagnosed while such an incident was open. SQL Server and ClickHouse give a database an ID of its own, and Culprit knows it again by that.
- **A MySQL group that lost a member.** The incident ends when that member is back or when another one takes its place, although the group takes a failed member off its list after a few seconds. A member that nobody saw failing gets an incident as well, when two complete lists in a row lack it. From MySQL 8.0.22 on, that incident also says what the server logged about it, for example that it became unreachable first. A rolling restart opens none. The cluster check also reports a group that can't lose any member, because it has only one or two. Incidents and checks name a member by its host and port. On MySQL 8.0 and 8.4 the collector reads the list of each server in the inventory every five minutes. A server without a group ends that read after three short statements.
- **A replica that can't connect to its source.** If the source refuses the login of a MySQL or MariaDB replica, or nobody reaches the source, the replica keeps trying and doesn't say that it stopped, so no incident opened. Now the same error in two reads, five minutes apart, opens one. It names the login if that was refused.
- **Who wrote to a replica.** A MySQL or MariaDB replica stops if a row that its source sends is already there, or if one that it has to change isn't. The incident now names the logins that have changed rows on the replica itself since it started, and says whether the replica lets clients write at all. They are called likely, because the server doesn't say which rows they changed.
- **Whose changes a cluster gave up.** If a member of a MySQL group or a Galera cluster has to give up many changes because another member changed the same rows, the incident names the logins and hosts that likely lost them. No server records whose change won, and the incident says that.
- **Errors of a subscription and queries that a standby cancels.** From PostgreSQL 15 on, they only opened an incident if somebody had once reset the statistics of the subscription or the database, and hardly anybody does. Now they always do.
- **Who kept a YugabyteDB node busy.** If the storage of a node is slow, the incident names whose calls it had at that time, with login, application, host, session, statement and share. If a process was killed, it names whoever used much of the memory shortly before. Both are called likely, because the node doesn't say who the cause was. If nobody did much, the incident says so. From YugabyteDB 2026.1.2 on, and with the right to turn on `yb_enable_global_views`, the collector also gets this from a slow node that it doesn't read. Without that right, and for a killed process, each node needs a target of its own.
- **Who writes to a subscription's tables.** If a subscription of PostgreSQL 18 or later stops at a row that is there already, the incident names other subscriptions that fill the same tables and the sessions that were writing to them at that time. The row itself comes from a transaction that has ended, and PostgreSQL doesn't keep whose it was. So a single session is only called likely, and of several the incident says that nothing shows which one it was. It also says what the server log can tell, on PostgreSQL 15 to 17 too.
- **Answers get better.** If a later read names the query behind an incident, the incident says it. If one part of an answer is missing, the rest stays, and the incident names the part and the reason.
- **Only news.** An incident gets a new revision in the archive only if it says something new. That Culprit asks a busy server again, or that a question has begun to run, isn't one. The numbers of the revisions can have gaps, and each revision names the one before it.
- **Long lists begin with whoever matters.** If more than 200 tasks of SQL Server use `tempdb`, Culprit's list now begins with those that hold 1 GB or more. If more than 64 requests and tasks wait for a page, the tasks that have waited for a second come first. Until now, the server chose who fit, so the task that filled `tempdb` could be missing.
- **Incidents of a whole SQL Server.** The collector can poll a server at once instead of each of its databases. It now does so every minute by itself, from SQL Server 2017 on and on Azure SQL Managed Instance. Until now, somebody had to approve that read first. These incidents open there by themselves: a request that waits for a lock, for its client, for query memory, for its turn to compile, for a worker or for a page, one that runs for long, and one that the server slows down because too much is written to the log. Nobody has tried this on a Managed Instance.
- **Questions about a whole SQL Server.** An incident of a server now asks the same questions as one of a database: who blocks whom, what the request runs, its plan, its memory, the page that it waits for, who holds the page of one of its tasks and, on a readable secondary, whether it holds up the redo. As a rule they go out before the next poll, while the trouble is still there. For a table in a database that Culprit isn't connected to, the answer has the database and the table's number instead of its name.
- **Answers while `tempdb` is full.** The questions who fills `tempdb` and who waits for its pages no longer need room there themselves, so they also answer when nothing is left.
- **Tables in the first file of `tempdb`.** If many sessions want the same page of `tempdb`, the incident now also names its table if the page is in the first file. Until now, it only did so for the other files, because SQL Server shows no GUID for the first one. If `tempdb` had a single file, such an incident never named the table.
- **One task that waits for a page.** If only one task of a parallel request waits for a page, the poll of a SQL Server database now opens an incident about it also for a page of `tempdb`, and before SQL Server 2019 about any page. The incident asks who holds the page.
- **What a request runs in an elastic pool.** If the login has rights on the database alone, an incident about a running request now has its statement and its plan in an elastic pool and on Basic, S0 and S1 too. Until now, Culprit asked for them together with the finished runs of that plan, which only the role `##MS_ServerStateReader##` may see there, so the server refused everything. Now the incident says that the finished runs are missing. If a server takes too long to list them, the rest stays as well. This wasn't tried on Azure.
- **Databases set to read-only.** If somebody set a SQL Server database to read-only, the incident about a long request there says that the database is in no availability group. Until now, Culprit asked for the replay of a secondary, and its question failed.
- **A question that isn't asked says why.** For example, it names the right that the login lacks on this platform. If the server is too busy, it names what was measured, the value and Culprit's limit, and it says that Culprit asks again. If a server is out of CPU or doesn't say how busy it is, Culprit looks every minute, and no question goes out only because some time has passed. Nothing stays "queued" for good.
- **Whoever stands in line isn't blamed.** A change of a table waits for a transaction that somebody forgot, and everybody who comes later stands in line behind the change. On PostgreSQL and SQL Server, the answer named the right session and still called the statement of the change responsible, in the case, in the list and in alerts. Now it says that this statement waited itself and that the others stood in line behind it. The answer names whoever has the lock first, and says what helps for both: end that transaction, or cancel the change so that the others go on at once.

### Early warnings

- **Before it hurts.** Culprit warns when a sequence of SQL Server will be full within 90 days, or one of its files or a disk of ClickHouse within a month. It warns up to a week before a table of ClickHouse has so many parts that the server refuses inserts. It also warns when a statement needs more time from week to week, when statements wait for each other for a quarter of a day, and when many sessions keep waiting for the same page.
- **More findings from the collector.** It reports slower plans together with the plan that was faster, statements that spill to disk again and again, damaged pages, readable copies that stay behind, deadlocks that PostgreSQL keeps counting, and deadlocks that a SQL Server instance recorded itself. Catalogs, settings and indexes that it had only saved until now are judged as well, so expect findings that you haven't seen before.
- **One list.** `culprit window --warnings`, the archive page and the tool for agents list the early warnings of several days. A warning never opens an incident and sends no notification.
- **PostgreSQL's transaction IDs.** If VACUUM no longer gets through the oldest table, Culprit says up to 30 days before when the transaction IDs or the MultiXact IDs run out. Until now, it only spoke up when the age was already high.

### Collector

- **Lower memory use after large reads.** The Linux collector image returns unused pages in the background. SQL Server reads now avoid extra copies of text and binary data.
- **A failure costs only itself.** A damaged capture, a question without an answer or an analysis that fails no longer holds up the rest. The collector tries it again a few times, then gives it up and says so. The same goes for an incident that Culprit can't bring up to date because of a fault of its own: the others of that poll go on, and this one says that nobody follows it any more. One wrong connection no longer prevents the start. If nobody can use what was seen when an incident began, its answer begins with a later look and says when that was. If the newest look can't be used, the statement that an earlier one named stays.
- **Pending investigations.** When the analysis rules change within the same storage format, the collector can finish queued work under the new rules. Each rules version runs once per capture. The 0.7.4 storage format requires a fresh queue.
- **Fewer routine delivery messages.** The collector groups successful delivery transitions into a five-minute JSON `service-status` event. It reports new failures, quarantines and recoveries immediately. The summary includes process memory where available, journal sizes and queue counts so you can compare memory use with the work still waiting.
- **SQL Server index coverage.** When the login can read index sizes but cannot see usage counters, the collector saves the sizes and names the missing permission. It leaves usage unknown, so a hidden counter cannot make an index look unused.
- **What an answer had no room for.** One analysis reads only so much. If a capture is there and no longer fits, the answer now says that, names the part that is missing without it, and gives the time of a read of the machines. Until now, it said that the collector had no such read or that the capture was damaged.
- **A storm that needs too much room.** If the open incidents of a database take all the room that they may, none of them ends for a new one, and the ends of incidents are always saved. The worst new ones open first. The others are named with the reason `incident-without-room`, and the next sample tries again. Until now, such a sample was lost as a whole.
- **Incidents end on crowded servers.** On PostgreSQL, YugabyteDB, MySQL 8.0 and MariaDB, every kind of incident now ends when its trouble is over, even if the database has more sessions than a poll takes. Until now, only lock waits did, and on YugabyteDB none.
- **InnoDB's list of the transactions.** It can be old if another tool reads it all the time, and it ends at 16 MiB. A poll of MySQL or MariaDB now notices both and says what it doesn't know.
- **Long queues on MariaDB and MySQL 5.7.** While these servers make InnoDB's list of the transactions, nobody else can change a row. With 1,000 sessions waiting for one row that took seconds, each time Culprit asked. Culprit now does without the list while more than 200 wait, in its polls, questions, Live and the scan, and says so. The incident then takes who waits and who has the row from InnoDB's status text, or at least says how many wait.
- **One queue is one incident on MySQL and MariaDB.** With 140 sessions waiting for one row, Culprit opened an incident for each of them, because its polls didn't know who had the row. Now a poll asks for that as well, and everybody behind the same session is one incident, on every engine also if the holder's name comes later.
- **An `ALTER TABLE` behind a forgotten transaction.** On MySQL and MariaDB, everybody who waits behind such a change is one incident too. It names who left the transaction open, what that session ran last, and how many of the others wait behind the `ALTER`. MySQL 5.7 and MariaDB start without the list that shows this. There it's one incident as well, which says how many wait and how to turn the list on.
- **Live and long queues on MySQL and MariaDB.** Live names who has the row also if hundreds of sessions wait for it. Until now it then named nobody.
- **Lost reads.** If the connection breaks during a read, the collector asks the server whether the read has ended, and goes on by itself when the answer is clear.
- **MySQL and MariaDB from other builders.** The collector now starts its reads by itself on the MySQL of Ubuntu, Percona and Oracle's commercial builds, and on MariaDB Enterprise. Until now it refused them all, because their versions have more than three numbers, such as `8.0.36-28`.
- **Servers that let nobody in.** If a server doesn't accept Culprit's connection in time, nothing was sent, so nothing has to be acknowledged any more. Culprit says that the server can't be reached or is too busy or too full, and `/ready` says when the collector last tried. The collector tries again after one minute and then every two.
- **Full elastic pools.** If an elastic pool has reached its limit of workers or sessions (error 10936), the collector now holds back with every database of the pool's `admission_group`, as it does for error 10928 of a full database. Until now it took that for an ordinary failed query.
- **Crowded servers.** If there are more sessions, statements, settings or tables than a read can take, it keeps the most important ones and says that there are more. Until now, it often kept nothing.
- **Busy ClickHouse servers.** From about 370 statements a second on, the reads of ClickHouse's logs were refused, so Culprit said the least where the most happened. They now take less load and go over more of the log. If that isn't enough, they look at the last 5 minutes or the last one, and the coverage says so. If nothing fits, `/ready` names the source. Until now, one statement that took longer than its time limit also cost the whole poll. The collector also threw away its list of running requests if one of them had begun in the last 15 seconds, or if two of one user ran for longer than that. On a busy server that was almost always the case, so a long request could open no incident there.
- **A locked table on ClickHouse.** If a table is locked while the collector reads a list of ClickHouse, only that list is missing, and the capture names it. Until now, the whole capture was lost. A long list also no longer ends early while the other lists of the same capture are short, and a finding about a table with too many parts shows the saved rows that it rests on.
- **Two incidents for one trouble on ClickHouse.** Now and then the collector took a server for a restarted one, or a query that was still running for another one. Then the same trouble opened a second incident, and the questions of the first one stayed without an answer. Now the server itself says whether it was started again and when a query began.
- **SQL of PostgreSQL's and YugabyteDB's statements.** The collector learns it from the sessions that run them. It doesn't read the text file of `pg_stat_statements` for that.
- **PostgreSQL 14 to 17.** Their statement counters are read as well.
- **Databases with many tables.** The collector reads the tables and indexes of PostgreSQL, MySQL, MariaDB and SQL Server in parts, up to 100,000 rows, and lets the server rest after each part. A part has 500 tables, and on SQL Server 200. Until now, SQL Server ended the connection if a page of such a list took longer than a second, and then there was no list at all. Such a large list comes once a day. No advice is given for a table that was dropped meanwhile. If a list can't be finished in 15 seconds, `/ready` names it and says how many tables it reached. A configuration of your own that sets `max_snapshot_rows` to 10,000 keeps that limit.
- **YugabyteDB without approvals.** On YugabyteDB 2026.1, the collector now looks at the sessions of a node every minute by itself, and names who waits and who blocks them. It also reads what the statements of that node have cost every hour, and the tables and indexes every six hours. Until now, it did so only after somebody had approved each of these reads. Other versions still need such an approval. A poll that ends on another node than it began, or after a restart, is thrown away.
- **Large databases on YugabyteDB.** If a database had more than 10,000 tables or indexes, the report of a scan showed none of them. Now it shows the 10,000 largest and says how many there are. The collector keeps the largest too. Until now, it kept the oldest, and new tables were missing. Partitioned tables and indexes whose build isn't done always come first. How large a table is comes from its last `ANALYZE`.
- **MySQL and MariaDB without approvals.** The collector now also reads by itself what the statements cost, the counters of the server and of InnoDB, and the state of the replication, all every five minutes. On MySQL it reads the server's error log as well, and on MariaDB the state of a Galera cluster and of the thread pool once a minute. So a stopped replica, a node that has lost its cluster, refused connections, an error of the server or a statement that needs much more than usual opens an incident without any setup. [What these reads cost](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md#configure-and-validate)
- **YugabyteDB's indexes in saved evidence.** Duplicate indexes, foreign keys without an index and scans that a missing index explains are now found in what the collector saved. Until now only a live scan found them, because the saved list of indexes didn't say which columns are hashed.
- **Unused indexes on YugabyteDB.** Culprit finds them in what the collector saved. Each node counts only its own reads, so an index is unused only if every node says so for a week. If one of the nodes wasn't asked, Culprit names it.
- **No size is no longer 0 B.** If nobody knows how large an index is, a finding about it says nothing about its size. Until now it said that dropping it frees 0 B.
- **What MySQL's findings rest on.** A finding about row locks, metadata locks or undo logs that comes from saved evidence now links to the numbers of MySQL or MariaDB behind it.
- **Why a list of indexes gives no answer.** If the collector saved only a part of a long list, the checks for unused and overlapping indexes now say which list it was and how many rows it has.
- **Unattended databases.** `/ready`, `/metrics` and `culprit collect outbox status` name each database that nobody has read for 15 minutes, with the reason. `culprit_collector_starts_within_an_hour` and `culprit_collector_last_end` show a collector that keeps restarting, and why.
- **Failures in PostgreSQL's log.** The collector can now follow the log's files with only the name of their folder. Until now, another program had to keep a list of them. An incident about a failed statement names the statement with its values masked, and who ran it: login, application, host and database. Entries that the collector couldn't read or had to leave out are in the coverage. If nobody named the log of a server, the start of the collector and the reports about the server say what is missing and how to switch it on. If you already use `inventory` in `file_feeds`, write `"files": { "inventory": … }` instead. [How to switch it on](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md#scheduled-postgresql-log-pickup)
- **PostgreSQL's log without its files.** From PostgreSQL 15 on, the collector can also read the server's JSON or CSV log through the connection that it has anyway, so it needs no access to the folder. An administrator gives the login `pg_monitor` and runs a script of ours once, which creates a small function that gives out parts of the log and no other file. Whoever may execute it can read the whole log, also the values in logged statements. Until this read is approved, only a schedule of the server with the dataset `native-failures` starts it. [How to switch it on](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md#the-log-through-the-connection)
- **Failures and deadlocks in YugabyteDB's log.** The collector can now follow the log of a node. An incident names the statement that failed, or the session that the node ended because of a deadlock, with its statement and the IDs of the other transactions. Values are masked. If nobody named the log of a node, Culprit says what is missing and which setting to switch on. `culprit logs` reads such a file too. [How to switch it on](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md#scheduled-yugabytedb-log-pickup)
- **Refused credentials.** If Azure Data Explorer, ClickHouse, Azure Blob Storage or S3 refuses the collector's credentials, `/ready` and the log say so. Until now, it looked as if the store didn't answer.
- **An address that is taken.** If the collector can't have the address of its health output, it names that address and says whether another program uses it or the machine refuses it. Until now, it said that its store had failed.
- **A dropped column.** If the warehouse loses a column while the collector runs, sending pauses and `/ready` names the column. Once it's back, sending goes on by itself.
- **Less load.** Several reads of SQL Server need far less memory or none at all, so they no longer wait behind the problem that they should explain. The poll that notices incidents needs none. While hundreds of sessions wait for one lock, Culprit's questions no longer use a view that takes much processor time just then. PostgreSQL no longer compiles Culprit's own statements, which took it far longer than running them.

### Archive

- **Smaller plan archives.** When the same complete execution plan appears in many intervals, the recovery archive reuses its compressed text within the same source scope and redaction version. Each interval keeps its own measurements and evidence. Replay verifies the original bytes. Missing or truncated plans retain their original status.
- **The worst first.** `culprit window` begins with the worst case of the time you ask for and says how many it leaves out. If it reaches a limit, you get what was read until then. How long it takes no longer depends on the size of the archive.
- **Every incident of the time you ask for.** To show an incident that Culprit had asked the server about, `culprit window` needed the private original of its record, and one answer opens at most eight originals. The other incidents were only counted. Now the archive's own rows are enough. An incident that still can't be read is named with its ID and the reason, and an answer says when nobody opened the originals behind it.
- **What is gone.** A check that found more cases than it lists no longer counts as proof that a case it doesn't list is gone. In the answers of `window`, also for agents, `conclusive_checks` leaves such a check out.
- **Findings after an update.** The lists keep what the earlier version found until the new one has looked at the same read again. If it finds nothing there, the finding is gone. If it lacks something that the check needs, the earlier answer stays. Until now, the lists of the warehouse left out every finding of the earlier version at once.
- **Not there yet isn't good news.** If you ask for an hour that just ended, its query history can still be on its way. `culprit window` now says up to when it has arrived and when the next part usually comes, and it says when that part is late.
- **One query for the warehouse.** `PilotAnswers` returns the incidents and findings of a database and a time, the worst first, with the SQL and who is responsible. An alert can print `SeenFrom`, the time since when an incident goes on.
- **Each cause once.** The findings list has one row for a cause, not one for every hour in which it was found again.
- **The time at which it happened.** An answer about an hour is found under that hour, even if the collector read it much later. Until now, it was found only under the time of the read. If the server's time isn't known, the answer says so.
- **Alerts after an outage.** The alerts of the warehouse go by when something arrived, and no longer by when it happened. What an outage held back is told when it arrives, with the time it is about, and an incident that is over by then says so. The ten worst come one by one, with the number of the others. Each incident is told once, also when only a later analysis could see it. A serious finding is told again only if it got worse or was gone for a day. A deadlock or a failed job goes by its arrival too, up to a day after it happened, and is an incident like the others, so it raises one alarm and no longer two. It is filed under the time at which it happened, and no longer under the time at which Culprit read it, if the server gives that time in UTC. The alarms name the database, and an incident that can't be told because its first record is missing has an alarm of its own.
- **What the nodes of a YugabyteDB cluster had left.** `culprit window`, the archive page and the tool for agents say when each node had the least memory and the busiest CPU in that time. An incident says what the nodes had left when it began, from the read closest to that moment. Until now, only a live scan showed the nodes. If the login may not read them, or if nobody read them close enough, the answer says so.
- **Late reads.** The status, the fleet view and the alarm know how often each source is read. An alarm now means that a read is late by its own rhythm, and it names the source. Until now, a database with an hourly read looked late most of the time.
- **A damaged row costs only itself.** If a row of the archive is damaged, incidents, windows, resources and the fleet still show everything else. They say how many rows couldn't be read, and from which time.
- **An hour while analyses wait.** `culprit window` and the archive page read the list of what waits in the archive once for each answer. Until now, they read it twice for each capture. If thousands of captures waited for their analysis, the answer ended early, with fewer captures than there were.
- **Large archives.** The status, the fleet view and the alarms of the warehouse take a fraction of the time that they took. With a million stored analyses they answer within seconds, where a small server ran out of memory before. The Grafana alarm about missing data asks every five minutes instead of every minute, because a read counts as late after half an hour at the earliest, and this question is the most expensive one. The alarm about new incidents still asks every minute. The guide of the operator pack says how to set a minute for both.
- **Incidents without news.** If nobody has read anything about an open incident for 7 days, the status and the fleet view no longer count it, because nobody would ever say that it ended. They say how many of those there are, and when the oldest one was last seen.

### Fixes

- **Tables and query history of every SQL Server.** `culprit collect` read tables, columns, keys, indexes, statistics, partitions, triggers, missing indexes and the history of Query Store only from SQL Server 2022 and from Azure. SQL Server 2017, 2019 and 2025 were called unsupported, although they have all of it. Culprit now reads them from every release from 2017 on, also from later ones.
- **MySQL schemas with many tables.** With about 2,000 tables, a scan ran out of time and then said nothing about the use of the indexes, because that read alone took 33 seconds. It now takes a fraction of a second, and so does the list of tables.
- **MySQL and MariaDB outside UTC.** The age of a transaction, deadlocks and the slow log are right on servers with another time zone. A session that builds an index no longer makes the whole poll fail.
- **Live progress of MySQL statements.** With the plan, the progress of a running statement failed as a whole on every MySQL server, because Culprit asked for the plan in a way that MySQL refuses. Now the plan is there. If a statement has none, as an `ALTER TABLE` or a statement that waits for a table, or if MySQL doesn't show it, as that of another login's statement, only the plan is missing, and the answer says why. MariaDB gets the same answers. There a session writes the plan of its statement itself, so one that waits for a row or in `GET_LOCK()` shows no plan until it goes on, and Culprit says so at once. Beside the plan of a statement on MariaDB 10.9 or newer, Culprit no longer says that this needs MariaDB 10.9.
- **YugabyteDB 2025.2.** Scans, Live and the collector failed on it, because Culprit asked for a function that only came with 2026.1. Both releases are tested now. On 2025.2, Culprit says that there are no views of the whole cluster, and how an administrator switches on the history of the plans.
- **PostgreSQL and YugabyteDB settings.** The report shows the server's settings and no longer the time limits that Culprit sets for its own session.
- **Unknown stays unknown.** Reads that failed, were cut off or weren't allowed are named as such in many more places. They no longer look like zero, "none" or an all clear.
- **Index advisor.** It shows writes and reads a day only if the server's counters allow it. Some of these numbers were too low.
- **Checks that stayed silent.** Some checks compare with a day, but on some engines Culprit didn't know since when the server counts, so they never reported anything. A scan now finds tables with too many indexes on SQL Server and PostgreSQL, and tables that are often read in full on PostgreSQL. On SQL Server, it also finds trouble with compiling, with workers and with the queue for query memory that came since the server started and is over now.
- **Tables that are read in full.** If the scan couldn't read every statement, the finding says so and no longer sounds as if no statement did it. A table is reported from 100 million rows a day that were read without an index, or if the statements behind it take at least a minute a day. Until now, 5 million rows were enough, which is about a second of work.
- **Counters that somebody reset.** On PostgreSQL and YugabyteDB, the timeline shows when the usage counters were reset, with the time that the server names. Until now, it only said between which two scans that was.
- **Damaged pages.** A scan says when page checksums are turned off on PostgreSQL, MySQL or MariaDB, because then nobody would notice a damaged page.
- **Who changed what.** A scan says when nothing on a PostgreSQL, MySQL, MariaDB or SQL Server keeps an audit trail. If the login can't see that, it names the right that is missing. For an Azure SQL database it asks Azure, with your Azure CLI sign-in. The collector doesn't read this setting.
- **Indexes that somebody is building.** On PostgreSQL, a running build no longer counts as one that failed, so nobody is told to drop it. Advice for an index says how to see a build that no list shows yet. On SQL Server, it first names an operation that is paused or still running on the table, because the server refuses to build another index there until it ends.
- **Indexes of partitioned tables.** On PostgreSQL, an index that some partitions still lack is no longer called a failed build. The first scan names those partitions and gives the SQL that completes it. The SQL for a new index builds each part while others go on writing. Until now, the server refused it. A drop there stops everybody who uses the table, so the advice begins with that, and its SQL gives up after 2 seconds. On YugabyteDB, a scan now lists these indexes and gives the same kind of SQL.
- **Partitioned tables that somebody analyzed.** PostgreSQL gives such a table a size of -1 pages. The collector then refused the list of all tables of that database, so its archive had none.
- **Dropping an index on YugabyteDB.** The server waits for nobody: an open transaction that has written to the table fails. Every advice for such a drop now begins with that.
- **The lock behind a blocked session.** On MySQL and MariaDB, Live asks a second time for the table and the index of the lock. If that failed, they were missing and nothing said why. Now a note says it.
- **Live without the locks.** If the server can't list the locks in time, Live now says so above the chains and not only among the limitations below them. An open view asks such a server at most once or twice a minute instead of every few seconds. `culprit blocking` says it before the chains too.
- **One session that can't be true.** A single bad row no longer costs the whole list of sessions, on SQL Server, PostgreSQL, YugabyteDB and MySQL. Culprit leaves it out and says so.
- **Hidden values.** Shared reports keep the names of procedures and SQL Server's query hints. They no longer have checksums from which somebody could confirm a guessed value.
- **The last full backup of a SQL Server database.** The collector takes the newest 64 backups of a database. With a log backup every five minutes that's a little more than five hours, so Culprit didn't say that the last full backup was too old. Now it also looks for the newest backup of each kind before those, and it says if there are more that it didn't read.
- **Statements that the server refused.** If an apostrophe isn't escaped, as in `'O'Brien'`, or a value has no quotes, the server refuses the statement, and nobody can say which parts of it are values. Until now, Culprit masked such a statement like any other when it read a PostgreSQL log file or a SQL Server event file that you supplied, so a part of a name could stay readable. Now it leaves the statement out and says why. The same goes for the error events that the collector reads on SQL Server, for the last statement of an idle session on MySQL and MariaDB, and for that of a session whose transaction has failed on PostgreSQL and YugabyteDB. On MySQL and MariaDB it's also left out if another error came first, such as a missing table, because the server then never got to the value. Reports and archives that you already have keep what they contain.
- **Who ended your statement.** If a statement of yours doesn't get to its end, Culprit now says whether you stopped it, Culprit did at the time limit or the server did, and after how long. After a change on PostgreSQL it says that the server rolled the statement back, because the server's answer proves it, and that only what the statement did outside its own transaction can remain. The other databases can have made the change already, so there it asks you to check.
- **Agents and the time limit.** If a statement of an agent ran out of time, the answer said that it was cancelled, although nobody knew that yet, and the connection stayed closed. Now the answer waits for the server.
- **ClickHouse.** Your own statements have limits of their own, and leaving one stops it on the server.
- **ClickHouse's query log.** On older servers, a read of 15 minutes went over the log of the whole day. From about a million statements a day, ClickHouse refused such reads later in the day, so failures, slow statements and the timeline were missing. Now a read goes over only the minutes that it asks for. Queries that use a table function, for example to load files with `s3()`, were missing from failures, slow statements and the timeline, too. Now they count for the database whose tables they use. An incident about a slower query no longer says that its plans couldn't be read if the server doesn't record plans, for example ClickHouse 26.8.
- **Tempdb space, query memory and failed requests for memory.** On SQL Server, `culprit scan` with `--collect-task-space`, `--collect-request-memory` or `--collect-memory-failures` now prints these sections too, and the Markdown report has them. Until now, only the app and the JSON showed them.
- **Forced plans since SQL Server 2022.** Culprit didn't know to which replica a forced or recommended plan belongs, on any server. So a scan never said that a forced plan reads a whole table although an index would do, and it gave no commands to force a plan or to take one back. Now both are there on every server without readable copies that record their own statements. If a server records those too, the scan says that nobody knows whose plan it is.
- **Replica groups of SQL Server 2025.** If the history of a query couldn't be read, the page asked you to choose one of four replica groups, also for a database that has no copies. Now it says why the history is missing.
- **Compile times on your own SQL Server.** The collector now keeps the texts of the statements that compiled the most, so an incident or a report from the archive shows them. Two reads are compared only if the database wasn't restored in between.
- **Automatic tuning from the archive.** The JSON about what SQL Server's automatic tuning, plans and hints say had keys in place of sentences. Now it has the sentences.
- **SQLite.** A scan lists the rows that break a foreign key. If you ask for more or less than the last day, the errors in the log are those of that time.
- **Who holds query memory.** On SQL Server, the session that held the memory, or one that waited for it, was sometimes missing from the answer, at random. Culprit now names it. It also says how much each session held, puts the one with the most first, and sums up many small ones in one line instead of blaming them.
- **Who waits for query memory on SQL Server 2017.** The server can note that a request asked for memory up to 7 milliseconds before that request began. Culprit then took it for another request, and the incident found nobody who waited. Now it finds the request.
- **A waiting task without a page.** SQL Server sometimes lists a task that waits for a page and doesn't say for which one. Until now, Culprit then had no answer about anybody who waited for a page. Now only that task is missing.
- **A login that lacks a right.** A scan says once which right is missing and what it can't read in full without it. Until now, a login with rights on one SQL Server database read "Permission denied (code 300)" 19 times, and never the name of the right.
- **A SQL Server database with a dot or a bracket in its name.** In `Shop.Orders`, Culprit called rights missing that the login has, and left out the reads that need them. SQL Server reads such a name as two names, unless it's quoted.
- **Lists that a server shortens without a word.** MySQL, MariaDB, ClickHouse, PostgreSQL and SQL Server leave out what a login may not see, and raise no error. A scan and the collector now find out whether the login sees everything. If it doesn't, they say which right is missing. If nobody can know it, they say that.
- **Rights through a role on MySQL and MariaDB.** If a login had the right to see all sessions only through a role, Culprit asked nothing about who holds a lock, and a poll called its list incomplete. Now a role counts as much as a right of the login itself, and each poll sends three queries fewer.
- **MariaDB with a login that may only read.** The server hides the keys of all tables from such a login. Culprit then reported every table as one without a primary key. It now reads the keys where the login sees them. For the rules of foreign keys, the guide names the right that is needed.
- **Temporary tables.** A read of a table called `#open` or `#update` isn't refused any more.
- **A collector that is behind.** It only compared its last capture of the settings with the one before, so nobody learned of a change in between. Now it compares each capture. If it had no room to keep the earlier one, the report says so.
- **One changed table.** On SQL Server, a table that somebody changed between two reads of the collector silenced the checks of all indexes in the database, also after a new index or a rebuild. Now only this table is left out until the next reads.
- **A cancelled connection test, preview or tool call of an agent.** Culprit now asks the server to stop and waits for its answer. Before, it dropped the connection without one, and you had to confirm that nothing runs any more before the next test. Now you only have to do that if the server doesn't answer.
- **Indexes that nobody reads.** SQL Server only says when a table changed, and a nightly rebuild changes it too. So every index looked new, and no unread one was reported. Culprit now sees from its counters that it's still the same index.
- **Waits for the log limit.** SQL Server also slows down the log if a replica doesn't keep up, if the copy in another region is smaller or if the log could run out of space. Each of these waits now opens an incident that says which one it was.
- **The plan of a request that has ended.** If a long request on SQL Server ended before anybody looked, the collector refused the question about its plan. It now asks.
- **The table of a page in another database.** After a poll of a whole SQL Server, an incident now names this table itself, and not only the command that finds it.
- **A full `tempdb` and the statement that runs.** Culprit now still reads the text of a request. Only its plan is missing, and the report says why.
- **Large query histories of SQL Server.** An hour with more plans than one read takes begins with those that did the most work. The report says what the others did together, and none of them counts as one that didn't run.
- **Counters of indexes.** A SQL Server database with 2,000 tables and more never had them, because the question took too long. It's now asked in parts.
- **A copy on Azure SQL Managed Instance.** If it's missing in its group, the advice no longer says to add it again, because there only Azure can do that.

### Before upgrading

- **Drain every collector before you change the warehouse.** Start each one that writes to this warehouse with the old version and `--delivery-only`, and wait until nothing is pending. The old version can't deliver after the change, and the new one can't read what the old one still has. [Move a collector to 0.7.4](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md#move-a-collector-to-074) has the steps and commands.
- **Then update the warehouse.** Six tables change, and the functions and views have to be replaced. The collector sends nothing until all of it is there. Generate your query helpers again as well, and import the Grafana alerts again. After that they show only what 0.7.4 writes; older rows stay in the tables.
- **Changed columns.** `AffectedQueries`, `CulpritQueries`, `CandidateQueries`, `Mechanism` and `Caller` of incidents and `OriginalQuery` and `EstablishedCause` of findings are no longer filled. Use `Participants`, `ResponsibleParts`, `Headline` and `Sql` in your own queries and dashboards.
- **Collector.** Start it with an unused `persistence.generation` and a fresh recovery prefix. An incident that is open at that time starts as a new one.
- **Limits of the collector's queue.** The collector refuses to start with limits for its queue that one damaged capture would use up, and names the least that is enough. With the default read budget that is 7 captures and 255 MiB, and with the shipped configuration 383 MiB for MySQL and MariaDB. The defaults, 8,192 captures and 1 GiB, are far above it.
- **Saved work.** This version can't open scans, captures or collector state from earlier versions. Scan again after the upgrade.
- **Alerts.** `culprit collect notify` starts a new history, so it reports open incidents and findings once more.
- **Findings with a new ID.** Slow storage gets a new ID once. It shows up as one fixed and one new finding in your first comparison.
- **Deadlocks with a new ID.** One deadlock now has the same ID in the app, in the archive and in an imported file. Deadlocks in an existing archive appear under new IDs. In `CulpritDeadlocksV1`, `EventPosition` is that ID. Older rows keep what they have there, so a deadlock that both versions saved is in the table twice.
- **JSON.** In the answers of `incident` and `window`, also for agents, `case` says who took part, what they ran and who is responsible. It replaces the lists of affected, culprit and candidate queries. In the answer of `waits`, `operations.multixacts`, `operations.sqlite` and `operations.cluster` become the one list `operations.health`.
- **JSON of all scans.** `pressure.uptime_hours` is gone. Each table and each total says itself since when it counts in `counted_from`, and each index in `counters_since`. If one is missing, nobody knows it.
- **JSON of SQL Server scans.** In the JSON of `culprit scan`, `index_configuration`, `indexed_views`, `performance_counters` and `numa_nodes` are missing if the scan has nothing about them. Until now, they were empty lists. `cdc` and `change_feed` stand beside them and no longer inside `change_capture`, also in the answer of `waits`. There, the report in `performance_counters` says itself why it has no counters, so `performance_counters_unavailable` and `counter_ratios_unavailable` are gone. The ratios of two counters stand inside that report, and in `counter_ratios` only if it has none. In the wait counters, `scope` says which elastic pool they belong to. It was called `pool_current`. A read of the processors, schedulers and memory of the server that contradicts itself no longer leaves out `instance_resources`: the report is there and says so.
- **Tables in an archive window.** In the `telemetry` of `culprit window --json`, `schema` lists the tables, indexes, columns and foreign keys that were saved last in the window, now for every engine. Until now, only SQL Server's were there. If the archive keeps back the filter of an index or the default of a column, it says `?`. An index also shows `?` for a column whose name was not saved in the window, and `gaps` says for how many indexes that is so.
- **JSON of an archive window.** In the `telemetry` of `culprit window --json`, `storage` and `memory_clerks` are one list now, `engine_reports`. Each entry has the capture and its time as before, and `report` names the engine and the report: how full SQL Server's files, its log and tempdb are is in `report.report.body` where `kind` is `storage`, and its memory clerks are there where `kind` is `memory_clerks`.
- **The server in a SQL Server scan.** With `--collect-shared-resources`, `culprit scan` now also prints what it read about the processors, the schedulers and the memory of the server. Every scan prints who waits to compile a query and how full those gateways are, and how full the files, the log and tempdb are. Until now, only the app and the JSON showed that. On a busy server, these lists start with the worst: the longest wait, the largest reservation, the longest queue, the fullest memory node, the fullest file. If the text leaves some out, it says how many there are. A saved read of automatic tuning starts with the advice that SQL Server itself rates highest. A saved read of the memory nodes is analyzed as `numa-nodes` (`numa_nodes` in `analyze_capture`), and no longer as `instance-resources`.
- **Browser packages.** `@culpritsql/plans` and `@culpritsql/plan-viewer` get a new minor version, because some of their types changed.

## 0.7.3

### Collector

- **No more restart loops.** A question about a busy Query Store hour that had already been archived could end the collector, and every restart did the same. The collector now takes back only the rows it needs. It also keeps a sample in its queue while something still reads it.
- **Query Store hours at the first try.** For some minutes after an hour closes, SQL Server can return one plan's counts in several rows. The collector now adds them up before the export instead of refusing the hour. A later read replaces the first one, so nothing counts twice. An hour with very many waits is analyzed too.
- **SQL Server catalogs.** Tables, columns, indexes, partitions, statistics and the other five catalogs are collected again. A check of our own had refused all ten.
- **A failed read holds up only itself.** Other databases in the same pool go on after two seconds instead of a minute, also when a long read timed out. The whole pool still waits a minute after a poll that timed out, lost its connection or had its statement fail, and longer while the server is under pressure or a read may still run.
- **Short waits.** An incident about a request that waited for a page keeps its evidence until its last revision is analyzed, also across a restart. It names the request, the page and the session that SQL Server reported. If the wait was over before anybody could look at it, the incident says that its cause is unknown.
- **Azure Data Explorer.** The collector looks for its rows when they are due instead of up to a minute later. The operator pack has four new queries. They measure how long activity and incidents take to arrive, and where polls are missing.
- **Reasons.** `culprit_collector_schedule_stopped` says why a schedule's last read ended early or what holds it back. `culprit_collector_evidence_unusable_total` counts samples that the collector needed and that are lost, damaged or too large, and the event `evidence-unusable` names each of them once. The age of the last observation counts only complete reads.

### Fixes

- **Plans with hidden values.** Hiding the values of a plan no longer changes its cost and time shares, and every such plan says that its values are hidden.

### Before upgrading

- **Formats.** The warehouse tables and the collector's saved state have the same format as in 0.7.2.
- **Query Store rows.** Runtime and wait rows of an hour have new record IDs. For an hour that 0.7.2 exported and 0.7.3 reads again, the views with one row per record show both rows, and a sum of your own over them counts that hour twice. The supplied Query Store functions count it once.

## 0.7.2

### Collector

- **One database no longer holds up the others.** A refused login, a lock timeout, a rejected statement, a full pool or a database that moved stops only the read it concerns. The collector reports each and tries again.
- **Outages.** When the archive or the warehouse can't be reached, the collector keeps its queue and goes on when they are back. A full queue no longer stops it or prevents its start. Limits that leave no room to finish the queue are refused with the least that is needed. Query Store hours missed in an outage follow up to 24 hours back, and `culprit collect gaps` lists what is lost for good.
- **Expensive queries first.** Each Query Store hour starts with the SQL and plans of its costliest queries. Settings, waits and other slower reads get their turn as often as their schedule says. An hour that can't be read makes way for the others and is tried again for a day.
- **Large catalogs.** Tables and indexes arrive in parts of up to 10,000 rows instead of running into a time limit.
- **Incidents.** A follow-up starts while the wait is still there, and also for a session without a running statement. A result names the exact evidence that is missing.
- **Readiness.** `/ready` gives a reason for each problem, such as `every-read-failing`, `warehouse-sign-in`, `columns-missing` or `delivery-behind`. Nothing is sent before the warehouse has confirmed its columns. It answers 503 only when the collector needs help.
- **ClickHouse as a warehouse.** The views for status and incidents start about 2.5 times faster.
- **New commands.** `collect admission accept-database` accepts a database that was replaced or restored. `collect service send-again` sends captures again that delivery had set aside.

### Changed

- **Shared reports and restricted agents.** They hide values from your tables and statements. Names of databases, tables, logins, applications and hosts stay, so a report can be used to find the cause. Passwords are always cut out.
- **JSON.** Facts of one engine about an index, a table or a query's cost are under `native`. Shares are fractions from 0 to 1. Index advice has `unjudged`, with a reason for each list, instead of `incomplete`. In MCP, `events` and `what_changed` return `title.text`, `detail.text` and `table`.
- **Metrics.** `/metrics` labels connections, targets and schedules with their configured names instead of hashes. Update dashboards and alerts that select a hash.
- **Commands.** `collect outbox acknowledge` is gone; use `collect admission acknowledge`. `explain` no longer takes `--yes-execute-on-production`. `collect notify` is marked experimental.
- **Browser packages.** `@culpritsql/plans` and `@culpritsql/plan-viewer` get a new minor version, because some of their types changed.

### Fixes

- **A failed read is no longer an all clear.** "Fixed", "No advice" and the green check marks need a read that succeeded. Otherwise the report says what wasn't read. A finding that a long list left out doesn't count as fixed.
- **Missing values.** Estimates, sizes, progress and chart samples that weren't read are shown as missing instead of 0. An unknown time window never raises a severity.
- **PostgreSQL.** Settings and statement counters are collected again.
- **Cancel.** SQL Server, MySQL, MariaDB, PostgreSQL and YugabyteDB stop a canceled statement on the server and roll back a change. When the server doesn't confirm it, Culprit says so.
- **Blocking.** Every view counts blocked sessions the same way and lists the most urgent chain first. SQL Server's parallel workers no longer count as blocked. If a read can lack somebody who waits, the view says that the session in front may be waiting itself.
- **Unused and overlapping indexes.** 0.7.1 never showed them on a real server. They are back with low severity, once the server has counted reads for at least a week. Each says how long that is and reminds you to check your other servers, and there is no ready-made `DROP` as long as their reads are unknown.
- **Duplicate indexes.** On PostgreSQL and YugabyteDB, an index that sorts NULLs to the other end is no longer called a duplicate.

### Before upgrading

- **Saved work.** This version can't open scans, captures or collector state from earlier versions. Scan again after the upgrade.
- **Collector.** Update the warehouse first: two tables have a new column, and the collector sends nothing until they are there. Then start with an unused `persistence.generation` and a fresh recovery prefix. [Move a collector to 0.7.2](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/collector.md#move-a-collector-to-072) has the commands.

## 0.7.1

### Collector

- **SQL Server access.** Databases with monitoring grants keep collecting activity, deadlocks and Query Store data when a neighboring database rejects the login or lacks read permissions. The collector reports and retries each refused read independently. Pool pressure and unconfirmed shutdowns still block shared work.
- **Local storage.** After archiving a failed SQL Server access check, the collector frees its local slot once it confirms the check ended without collecting data. Partial captures stay available for recovery.

## 0.7.0

### Collector

- **SQL Server monitoring.** Standard mode schedules activity and deadlock checks independently of Query Store. Databases in the same elastic pool share one scheduler and keep separate checkpoints. The planner targets a minute between incident polls when capacity and pressure allow it.
- **Expensive queries and plans.** The collector saves execution and wait counts first. It loads SQL and plans for leading queries by CPU, duration and reads before the remaining definitions. Interrupted work resumes from the local journal. ADX and ClickHouse can serve complete redacted bodies within the projection limits.
- **Warehouse queries.** Rank a saved window by CPU, duration or logical reads. Large windows can open a selected plan from its verified archive record without loading every plan tree. ADX readers now page reliably across text keys and identify observation types in the stored metadata.
- **Azure SQL deadlocks.** Missing, stopped or incomplete event sessions now leave visible coverage gaps. Configure a database-scoped event session to retain graphs and identify the queries involved. The collector does not create sessions.
- **Bounded reads.** Index, column and statistics collection pages through catalog keys. Canceled SQL Server reads must settle before the collector admits more work.

### Changed

- **Archive reads.** Query history retains logical reads per query and plan, plus physical reads per query. Hosts that already authorize archive requests can embed `ArchiveApi`. The standalone `ArchiveWebApp` takes the API and its network options separately.
- **CLI report JSON and exit codes.** Successful `scan`, `findings` and `analyze` commands now return `schema_version` 1 with `snapshot` and `findings` at the top level. `report_path` appears only for `scan` without `--full`. Update scripts that read a nested report or rely on an unversioned shape. When a named finding is still present, `verify` now exits with `3` instead of `2`, matching a triggered `--fail-on` threshold. Invalid command usage continues to exit with `2`.
- **CLI and MCP arguments.** Use `lint-sql`, `--fail-on high` and `--format md` in scripts. Each MCP tool accepts only its published selector. Use `id` for `finding`, `finding_id` for `export_finding` and `finding_ids` for `verify`. Omit `finding_ids` to verify all findings.
- **Plan Viewer integrations.** Supply translations and clipboard behavior through `PlanViewerHostProvider`. Each viewer tree can use a separate language and copy handler.
- **Rust pressure signals.** Pass a `Message` and either `SignalThresholds::AtLeast { watch, bad }` or `SignalThresholds::AtMost { watch, bad }` to `Signal::graded`. Both limits are inclusive.
- **Rust engine policies.** `NativeEngineSpec` now only selects [engine policies](https://github.com/culpritsql/culprit-sql-studio/blob/main/docs/ARCHITECTURE.md#selecting-native-policies). Operational reports take a verified read so they can reuse the original population checks.

### Fixes

- **MySQL and MariaDB pressure.** A scan keeps the running statement count when global status is unavailable and shows disk reads per second even when it cannot calculate the buffer pool hit ratio. Row lock waits remain a count until the server reports at least one hour of uptime.

### Before upgrading

- **Collector state.** Apply the warehouse schema generated by this version. Drain pending deliveries and stop the old owner before changing its assignment. Use a fresh local state directory and recovery prefix. The [Helm chart](https://github.com/culpritsql/culprit-sql-studio/blob/main/deploy/helm/culprit-collector/README.md) can retain the previous state on the same volume with `persistence.generation`. Confirm that the old owner has no in-flight database work before activation.
- **Warehouse access.** Review reader permissions before enabling Query Store collection. A reader with access to definition rows can now see complete redacted SQL and plans within the projection limits.
- **Notifications.** Drain pending deliveries and stop all writers that share `notify-dedup.json`. Upgrade them together. The first accepted delivery run replaces an incompatible journal with a warning. Queued retries and alert history can be lost, so an alert may repeat.
- **Saved work.** Keep source snapshots for reanalysis. Full reports now require analysis provenance and an assessment for each query in the workload. Save any drafts you need from older editor sessions. The editor restores only tabs scoped to the current connection target.

## 0.6.5

### Added

- **Trace a slow ClickHouse query to the work it did.** Studio and the collector link temporary writes from sorts, aggregation, joins, sets and packed parts to the recorded execution. Execution evidence also distinguishes CPU-slot, memory, worker-pool and read/write lock waits. Open the query to see the native counter, its unit and what to verify next.
- **Investigate provider failures from captured evidence.** Follow a lost PostgreSQL replication slot, failed TimescaleDB job, stopped MySQL or MariaDB replication channel, unhealthy group member, YugabyteDB memory limit, suspended SQL Server availability replica or failed SQL Agent run. Captures retain the native subject and the evidence used to verify recovery where the source supports it.
- **See replication pressure on the timeline.** Comparable captures reveal growth in retained WAL, replay distance, channel lag and replication queues. Each change links to both source observations and works with archived evidence.

### Fixes

- **Desktop packaging and security.** Studio uses matching Tauri 2.13 components and removes the old Linux GTK dependency with the GLib unsoundness advisory. Linux file dialogs use the system desktop portal.
- **Wait history in Studio.** The dashboard explains which wait statistics the selected database records, including ClickHouse query work counters.

## 0.6.4

### Added

- **ClickHouse diagnostics across SQL Studio, CLI, collector and Plan Viewer.** Connect to ClickHouse over read-only HTTP(S) (`clickhouse://`, verified TLS on port `8443` by default) to inspect `system.query_log` workloads, exceptions and time-bucketed comparisons, `system.processes` live requests, MergeTree schema and sorting keys, `EXPLAIN PLAN json=1` pipeline steps, and operational health across active parts, merges, failed mutations, Keeper and replication queues, `Distributed` send queues and asynchronous inserts. `culprit collect` captures bounded ClickHouse operational windows and targeted `query_id` + `system.part_log` follow-up investigations for ADX and ClickHouse archives, and `@culpritsql/plans` and Plan Viewer parse ClickHouse execution plan JSON offline.
- **Five additional interface languages.** SQL Studio, the web viewer and human-readable CLI output now include Simplified Chinese (`zh-Hans`), Japanese (`ja`), Korean (`ko`), Russian (`ru`) and Portuguese (`pt-BR`) alongside English, German, Spanish and French.

### Improvements

- **Unified Archives welcome screen and scrollable chart change lists.** **Archives** opens with an incident-investigation welcome card listing saved archives, supported warehouses (Azure Data Explorer and ClickHouse) and original-evidence stores (Azure Blob Storage and Amazon S3). Hovering or focusing a change marker on a time chart shows every recorded change in a window-bounded, wheel- and keyboard-scrollable list before selecting it to compare before and after.

### Fixes

- **Clearer scan failure messages and ClickHouse connection options in SQL Studio.** Failed scans show the full error message alongside workspace recovery details, and ClickHouse connection forms and cards omit SSH jump-host fields that ClickHouse's HTTP(S) transport does not use.
- **Keep Azure SQL firewall login denials from blocking later scans.** Login rejections from the SQL firewall (`40615` and `40914`) confirm that no database session started, so later scans and reads are not held behind unconfirmed connection work.

## 0.6.3

### Fixes

- **Recover a paused scan in SQL Studio.** When Culprit loses confirmation that a database request stopped, the desktop identifies the earlier request and keeps the last saved report available. After verifying that the request stopped, you can resume scanning in the app. Upgrades also recognize older workspace safety records and preserve pending work.
- **Reduce SQL Server collection overhead.** Memory-grant reads, activity sampling, index metadata probes, plan-cache lookups and Query Store reads do less work on the monitored database. Incident follow-ups retain their statement and plan evidence.
- **Read ClickHouse archives with native column types.** Archive filters preserve the types of the columns used to select published observations.

### Improvements

- **Set up telemetry archives in the desktop app.** The sidebar has an archive icon. The setup form groups the archive identity, telemetry warehouse and original-evidence storage, with credential guidance for each provider.
- **Browse more published telemetry.** Archive window views include schema tables and indexes, storage, memory clerks, grants, spills and jobs when the collector has published those observations.

## 0.6.2

### Fixes

- **Cross-region collector connection budgeting and warm pool reuse.** Bound connection acquisition and gateway-redirect login handshakes by the run's remaining `total_timeout_ms` while keeping `statement_timeout_ms` strictly on SQL statement execution, widen SQL Server baseline and diagnostic per-run timeout ceilings to 15 s (`1 s` per statement), widen persisted scheduler `max_reservation` limits on upgrade, and retain verified warm worker connection pools across scheduled collector ticks with non-blocking dead-peer eviction.
- **Azure SQL Database `standard` monitoring presets and collector `/ready` probe.** Support `mssql.cleanup` on Azure SQL Database and Hyperscale (`EngineEdition = 5`), bind and verify single-connection `SourceProfileGuard` authority across `operational`, `wait-counters`, `settings` and `deadlock-history` under `monitoring: standard`, record `unavailable` coverage instead of failing when `[culprit_deadlocks]` is not yet created, and decouple Kubernetes `/ready` from informational monitoring gaps and remote target errors while exporting `culprit_collector_schedule_failed`.

## 0.6.1

### Added

- **Qualified automatic SQL Server recipes and bounded incident follow-ups.** Validated built-in safety policies for bounded SQL Server and Azure SQL Database baseline recipes (`activity`, `settings`, `cleanup`, `operational`, `memory-failures`, `wait-counters` and `deadlock-history`) alongside bounded root-cause follow-up investigations across SQL Server, PostgreSQL and MySQL (blocking chains, live execution profiles, cache-entry memory, worker starvation, compiler admission, request memory grants, page-latch hot targets/holders/writers, Hyperscale log components, retained plans, tempdb task space and query compilation).
- **Six SQL Server production root-cause diagnoses and Gold deadlock synthesis.** Synthesize synchronous statistics refresh stalls (`sync-stats-refresh`), lock escalations (`lock-escalations`), blocked log reuse (`log-reuse-blocked`), operational pressure and configuration checks directly into `CulpritFindingsV1`, and synthesize bounded deadlock baselines into `CulpritIncidentsV1`.
- **Cloud posture checks and standalone catalog synthesis.** Added `Category::Posture` checks (`public-endpoint`, `unencrypted-connections`, `password-auth-enabled`, `audit-disabled`, `backup-retention-short` and `integrity-check-overdue`), cloud posture adapters, `PostureSnapshot` collection and standalone catalog warehouse synthesis.
- **Fleet triage, read-only archive web viewer and archived plan MCP tools.** Added warehouse-wide fleet summary views (`$NFleetSummary`), `culprit agent triage`, `fleet_attention` and archived execution plan MCP tools, archive compare views and the standalone `culprit-archive-web` viewer.
- **Alert notification engine and cloud inventory shard planner.** Added pluggable alert evaluation over warehouse windows with five notification channel sinks (`culprit notify`) and `culprit collect sync-inventory` with Helm and JSON shard configuration renderers.

### Fixes

- **Azure SQL Database process-epoch qualification.** Qualify local source and elastic-pool startup epochs from `sys.dm_os_sys_info` when `SERVERPROPERTY('ProcessID')` returns `NULL` on Azure SQL Database (`EngineEdition = 5`), and check `VIEW DATABASE STATE` / `VIEW DATABASE PERFORMANCE STATE` alongside `##MS_ServerStateReader##` so contained database identities acquire verified source continuity on standalone tiers and server-state-enabled elastic pools.
- **Packaging, cross-platform inventory rendering and mobile archive layout.** Dropped legacy Intel macOS desktop builds with parallelized release codegen, used OS-native secret token paths in `JsonConfigRenderer` on Windows, and fixed segmented archive filter wrapping on narrow viewports.

## 0.6.0

### Added

- **Synthesized warehouse diagnoses in ADX and ClickHouse.** The collector runs Culprit's pure diagnostic engine on sealed captures and publishes derived `CulpritIncidentsV1`, `CulpritFindingsV1` and `CulpritChangesV1` streams alongside `CulpritCollectorConnectionsV1` and the 13 raw evidence tables, plus S3 conditional-object recovery alongside Azure Blob.
- **Source-free archive investigation across Desktop, CLI and MCP.** Browse published resources, time windows, incidents, findings and changes (`culprit resources`, `culprit window`, `culprit incident`, `culprit mcp --warehouse-evidence` and **Telemetry archives** in the desktop app) using independent warehouse and recovery credentials, with no live connection to production databases.
- **Operator query, Grafana dashboard and paused alert packs.** `culprit collect queries` generates namespace-bound ADX and ClickHouse helper views, an eight-panel Grafana dashboard and three paused tabular alert provisioning rules with explicit publication and freshness guards.
- **Multi-step root-cause investigations.** Progressive capture and causal discrimination for parameter-sensitive plan reuse, tempdb/PVS space and cleanup retention, table-valued parameters (TVPs), page-latch hot targets and writers, DDL/metadata lock queues, worker starvation, PostgreSQL subtransaction/MultiXact SLRU pressure, commit/log flush pipelines, parallel worker/operator skew, slow client output consumption and readable-secondary redo/recovery conflicts.
- **Offline Extended Events (`.xel`) import and native job timelines.** Inspect local binary `.xel` files and exported XML offline in the app, CLI (`culprit logs`) and MCP (`analyze_event_xel`) with zero database connections, and project SQL Server Agent, PostgreSQL/TimescaleDB and MySQL/MariaDB scheduled job history with explicit clock qualification.
- **Standalone `@culpritsql/plans` WebAssembly package and Plan Viewer.** Parse, compare and render execution plans, deadlock graphs and binary SQL Server Extended Events (`.xel` and XML via `parseXel`, `parseExtendedEventsXml` and `ExtendedEventsViewer`) in the browser without database credentials or desktop dependencies.
- **Multi-arch GHCR collector image and OCI Helm chart.** Published `linux/amd64` and `linux/arm64` images at `ghcr.io/culpritsql/culprit-collector` and OCI Helm chart at `oci://ghcr.io/culpritsql/charts/culprit-collector`, defaulting to zero replicas with explicit source-quiescence and non-root security gates.

### Improvements

- **Broader provider and platform telemetry.** Expanded bounded readers across SQL Server, Azure SQL Database, Elastic Pools, Hyperscale (`sys.dm_hs_database_log_rate` and page-server I/O), Managed Instance, PostgreSQL, TimescaleDB, YugabyteDB, MySQL, MariaDB and SQLite, including readable-replica isolation, columnstore, full-text, CDC/change-feed, memory clerks and compilation gateways.
- **Standard monitoring preset and independent freshness.** Configure targets with `monitoring: standard` and track source acquisition, delivery, synthesis, verification and publication freshness separately without inferring recovery from missing data.

### Fixes

- **Bounded ADX alert and status queries.** Compact original-revision census keeps multi-cohort recorded-incident alerts and status checks well within Kusto memory and request limits without dropping conflict or completeness checks.
- **Cross-platform CLI and cancellation safety.** Run the CLI entry point on an explicit 8 MiB worker stack so saved-report commands never overflow Windows's 1 MiB main-thread stack, and preserve strict unconfirmed-cancellation fencing across native providers.

**Upgrade and preview note:** Saved scans and collector/recovery namespaces use updated contracts; take a fresh scan and initialize a fresh collector namespace after upgrading. Automatic SQL Server recipes remain gated (`Unqualified`) pending upstream Tiberius attention-acknowledgement support and per-deployment load qualification; live customer ADX rollout remains opt-in and starts with zero replicas.

## 0.5.6

### Added

- **TLS settings for new and saved connections.** Choose encryption and certificate verification when adding a connection or editing an existing one. Test the draft settings before saving; available options follow the database provider, and token authentication requires verified TLS.
- **Background collection (preview).** Collect PostgreSQL and Azure SQL Database telemetry through the CLI, with a durable local outbox, unattended Azure identity authentication, private Azure Blob recovery and ADX delivery adapters. Source collection and analytical delivery have independent progress and retry handling.

### Improvements

- **Broader telemetry coverage.** Archive statement statistics, persistent blocking activity, health, replication, settings and schema evidence through the same native readers used by scans and Live. PostgreSQL counter polling and SQL-definition collection have separate cadences.
- **Shorter plan explanations.** Dashboard and query summaries stay concise, with assessment details available separately.
- **More responsive coding-agent tools.** MCP tools handle requests independently, so a slow operation does not hold up unrelated requests.

### Fixes

- **Recovery and delivery.** Preserve progress through restarts and recovery-index outages; keep recent captures discoverable while historical delivery catches up.
- **Measurement accuracy.** Preserve large counters, native JSON, units, reset information and measurement scope. Peak memory remains distinct from average memory.
- **Collection safety.** Bound native reads and retain ownership through cancellation. Unconfirmed database work blocks replacement requests. Updated dependencies include the rustix memory-safety fix.
- **Website publishing.** Fixed provider documentation headings that prevented the website from building.

**Preview status:** Live ADX delivery and production-load qualification remain pending. Background collection is opt-in; deployment examples start with zero replicas.

## 0.5.5

### Improvements

- **Localization.** German, Spanish and French throughout the app and CLI, including dates and numbers.
- **Lighter startup.** Roughly two-thirds smaller UI entry bundle.
- **Index verification.** Compare plans with hypothetical indexes before creating real ones.
- **UI improvements.** Compact scan-error badge, better keyboard navigation and screen-reader support.
- **Broader validation.** Automated live-provider, cluster and SSH/TLS tests, plus updated dependencies.

### Fixes

- **SQL linting.** Improved migration checks and quick fixes that preserve subsequent edits.
- **Editor reliability.** Preserved tabs and undo history; closing a tab stops queued statements.
- **Language switching.** Cached advice and other report text refresh correctly.
- **Stability and safety.** Fixed Windows CLI crashes, plan-parser hangs and SQL-redaction edge cases.

**Upgrade note:** Take a fresh scan after upgrading; earlier saved scans and history use an unsupported format.

## 0.5.4

### Added

- **Remove connections from the app.** Each connection card has a Remove button with an inline confirmation, so connections imported from Azure Data Studio, VS Code, DBeaver or DataGrip, discovered in the cloud or added by hand no longer need `culprit conn rm`. Removing forgets the connection, its keychain password and this device's scratch editor tabs, and leaves the connection if it was open. Its saved reports stay on disk.

### Fixes

- **A removal finishes or leaves the connection as it was.** When the keychain refused to delete a connection's password, as it does when you deny its prompt, the connection was already gone, the error said otherwise, and the password stayed behind. The password now goes first: a refusal keeps the connection, and removing it again works.
- **A reused name starts with its own history.** A connection added, imported, discovered or renamed under the name of a removed one showed the removed connection's last scan on its card and when opened, until its own first scan. Those reports now move to `reports/.removed/`. A connection saved without a password also never reads one left in the keychain under its name, so another server's password can't be sent to it.

## 0.5.3

### Fixes

- **Scheduled digests know which lock escalations are new.** On a real server, `culprit digest --since` couldn't match a scan to the previous digest when grading lock escalations, so each table stayed high or medium severity for as long as its average since SQL Server started stayed high, even after the escalations stopped. A table with no new escalations now reads "none since" and leaves the digest's problems on the next run, and a table with new ones says how many happened since the previous digest.
- **Escalations over a weekend stay visible.** With the comparison working, a digest taken long after the previous one would have marked its new escalations as informational: Monday's after Friday's, on a two-day window. They now count as new however long the gap, because a digest's counts cover exactly the time since the previous one.
- **Digests compared with an earlier report.** `culprit digest --report … --since <report>` had the same mismatch on real servers, which dropped its lock-escalation comparison and its `pg_stat_statements` eviction comparison. Both now work.

## 0.5.2

### Added

- **SSH jump hosts.** Connect to private databases through a host or alias from your OpenSSH configuration. Add a route in the connection form or a saved connection's SSH settings, test it before saving, or use the CLI's `--ssh`, `--ssh-port`, `--ssh-key` and `--no-ssh` options. Culprit uses the system OpenSSH client, configured agent and already-trusted host keys; encrypted keys must be unlocked in the agent. The real database endpoint stays intact for TLS verification, AWS IAM, Microsoft Entra ID and cloud metrics.
- **Result value and row inspector.** Double-click a cell, press Enter or choose Inspect to explore long text and JSON in a side panel. Switch between raw and formatted JSON, inspect a whole row, move between rows and copy complete values. Large values expand on request, and JSON formatting preserves large numbers, duplicate keys and escapes.
- **CSV and JSON file export.** Export all loaded query-result rows across grid pages. CSV protects formula-like values when opened in spreadsheets; JSON preserves duplicate column names and native value types. Desktop files go to Downloads without overwriting existing files, and the browser demo downloads the same formats.
- **Data-tab filtering and sorting.** Enter a WHERE expression or click a column header to cycle ascending, descending and unsorted reads. Previews request up to 1,000 rows, show at most 100 per grid page and use read-only sessions, execution deadlines and the result-size budget. Sorting uses the applied filter; unsent edits remain marked as drafts. Open in editor carries the current filter and ordering into SQL.
- **Editor tabs remembered per connection.** Open tabs, unsaved SQL, saved-query links and the active tab survive restarts and connection switches. Renaming a connection carries its workspace along. Restoring tabs never executes their SQL or restores execution consent.

### Fixes

- **Reliable preview cancellation.** Leaving a table or Data tab, switching connections, reloading or closing a window retires its backend preview. Replacements wait for the retired request to release its slot. MySQL/MariaDB previews tolerate refused timeout settings and explicitly cancel their own tagged query when needed. Setup round-trips no longer consume the query's execution budget, and late server timeout replies no longer cause a false unconfirmed-cancellation warning.
- **Safer SSH routing and clearer connection feedback.** Parallel database connections keep separate SSH diagnostics, half-closed streams drain their final response, and owned routes and processes are bounded and cleaned up. IPv6 destinations and literal identity-file paths are validated consistently. Loopback databases reached through SSH retain remote environment defaults; invalid advanced fields are revealed, and unchanged settings do not show a misleading success toast.
- **Resilient editor state.** Opening SQL or a saved query does not duplicate tabs under development-mode remounts. Actions rejected at the tab limit are consumed once and cannot leak into another connection. Corrupt legacy state cannot block saving new workspaces; storage failures stay visible and preserve the last stored copy. Typing saves only changed SQL, and adding a tab updates its metadata and selection together.
- **Modal keyboard handling and long-text layout.** Result inspection and SSH settings keep Escape and keyboard focus contained when controls disappear or become disabled. Inline SQL, identifiers and finding verification steps wrap within their panels. The SQLite demo uses its database file path correctly.

## 0.5.1

### Improvements

- **Connection setup.** A searchable database picker replaces the provider button grid and shares a row with the connection string. Connection cards group database identity, endpoint, saved findings and settings more clearly.
- **Consistent provider branding.** The app and website use bundled, transparent provider logos. Product identities come from the shared engine catalog, including products that share a provider.
- **Complete plan examples.** The standalone Plans view derives its supported formats from the core catalog and offers captured sample comparisons for every supported database product. Coverage tests require formats and samples when a product is added.

### Fixes

- **Scalable Azure and AWS discovery.** Inventory is read in bounded cloud pages and retains at most 20 matching databases. Refined searches can reach later pages; incomplete searches explain their limits. CLI output reports whether more matches may exist, and bulk saving requires a complete search.
- **Responsive cloud searches.** Editing search terms or regions, replacing a search, or closing its panel cancels obsolete native work and releases its search slot. Late responses and cancellations cannot overwrite or retire the current search.
- **Cloud CLI lookup from desktop launches.** Azure and AWS executables are resolved from PATH and standard install locations on macOS, Linux and Windows, including Windows batch launchers. Only the child process's PATH is extended; shell startup files are not loaded.
- **Bounded cloud authentication and metrics.** Azure token acquisition and Monitor reads now share discovery's 15-second subprocess deadline, closed stdin, output limits and process-tree cleanup. Local process failures bypass the unsupported-metrics fallback.

## 0.5.0

### Added

- **YugabyteDB support.** A native YSQL/DocDB provider collects distributed statement counters, DIST plans, sharding and index metadata, retained plan history, sampled activity, unexpected terminations and shared node resources. Live views include native blocking, COPY and index-backfill progress. Hypothetical index testing uses isolated direct backends without creating real indexes. Node, role and retention scope remain explicit.
- **TimescaleDB support.** The PostgreSQL provider detects the extension automatically and collects logical hypertable sizes, row estimates, managed chunks and compressed storage. Plans and index advice target the owning hypertable, use supported per-chunk build syntax and keep ordinary PostgreSQL tables separate from managed storage.

### Fixes

- **Safer sharing and exports.** YugabyteDB dollar-quoted literals, distributed node identifiers and role scope are redacted. Plan comparisons derive their summaries from redacted plans so parameter values cannot leak through comparison prose.
- **Reliable provider collection.** Physical partition indexes retain their parent links, later lock rows cannot erase a known blocker, and active-session history uses the shared observation deadline. TimescaleDB collection preserves existing table metadata and tolerates objects disappearing during retention or concurrent schema changes.
- **Consistent engine advice.** Planning labels, affected-row counts, wait sampling, session-reset guidance and index advice follow declared engine and product capabilities. MySQL and MariaDB keep their own version-specific index syntax; hypertable advice avoids unsupported concurrent DDL.
- **SQL highlighting.** Punctuation remains visible when SQL text is highlighted.

### Documentation

- Engine parity now provides one comparison and a consistently structured guide for every supported provider, covering connection setup, permissions, workload and plans, live activity, schema and indexes, evidence limits and verified versions. The README and website use the same provider catalog.

## 0.4.4

### Fixes

- **Safer plan exports and updated dependencies.** SQL Server native-plan redaction handles parsed XML attributes, including alternate attribute quoting and encoded values. Vulnerable TLS dependencies are updated, and unused ZIP extraction is removed.
- **Bounded queries and reliable cancellation.** Queries and measured plans share a 30-second deadline across connection setup, validation and execution; observations and connection tests use 10 seconds after authentication. SQLite stops work when its deadline expires or its caller cancels, including time queued for a worker. Result grids retain at most 10,000 rows or 8 MiB of cell data, while network results are drained so a late database error is still reported.
- **Safer saved state and report selection.** Saves are published atomically, concurrent local updates are serialized, and the newest-report pointer follows scan time. Large report reads, exports, comparisons and store updates run in bounded background workers so they cannot freeze the desktop or monopolize async runtime threads.
- **Bounded query-log ingestion.** Large or growing logs are sampled within size limits, cut multiline records are discarded, and incomplete coverage is stated explicitly. Invalid or extreme duration values cannot produce infinite totals or variance.
- **Plan and MCP crash fixes.** Malformed, oversized and excessively deep SQLite plan trees are rejected before building them. MCP tool calls keep engine operation state off the caller's stack, preventing a stack overflow while opening captured plans.
- **Current connection and window own their results.** Late responses from a previous connection, time window or overlapping scan cannot replace the active report, clear its progress indicator or surface a stale error. Failed API initialization can be retried. Renaming a connection carries its active session and remembered window to the new alias and submits only once when Enter is followed by blur.

### Performance

- **Lower saved-report memory use.** Replay skips obsolete derived views, releases unused JSON early and shares identical retained snapshots and native plan text. Readers that need only a snapshot or comparison statistics avoid replaying the entire report.
- **Responsive large workloads.** Query lists are paginated and query summaries are indexed. Editor linting releases its snapshot-cache lock before analysis, allowing other editor requests to proceed.

## 0.4.3

### Added

- **Multi-statement execution and multiple result panes in the SQL Editor.** Clicking **Run** (`⌘↵`) on a script or selection containing multiple `;`- or `GO`-separated statements now splits the script into individual statements (respecting single/double/backtick/bracket quotes, PostgreSQL dollar-quoting, and comments) and executes them sequentially in order. When a batch returns multiple row sets, the output pane renders stacked result grids with per-statement row counts, durations, and SQL snippets.

### Fixes

- **Runnable `lock-escalations` Extended Events session script.** Comments out the illustrative `WHILE 1 = 1` batching loop template in `lock-escalations` findings so opening the script in the SQL Editor runs the `CREATE EVENT SESSION` + `ALTER EVENT SESSION` + `SELECT` statements immediately without syntax errors.
- **Smart `Open in editor` filtering and parameter substitution.** Hides **Open in editor** on parameterized write statements (`DELETE`, `UPDATE`, `INSERT`, `MERGE` with `@par0`, `$1`, `?`), queries with more than 10 unbound placeholders after plan parameter substitution, `my.cnf` INI snippets, standalone `OPTION (...)` query-hint fragments, unfinished `<placeholder>` / `…` templates, and DDL/maintenance statements on read-only SQLite connections. For SQL Server `SELECT` statements whose captured plan records compiled parameter values, **Open in editor** automatically substitutes the compiled values into the query.
- **SQL Server Plan Cache parameter declarations.** Splits leading `(@P1 int, …)` parameter headers in `sys.dm_exec_sql_text` plan-cache entries into `QueryStat.parameters` and `QueryStat.text` (matching Query Store).

## 0.4.2

### Fixes

- **Timespan window baselines for cumulative counter findings (`lock-escalations`, `hot-rows`, `operational-errors`).** Selecting any timespan window (`1h`, `6h`, `24h`, `7d`, `30d`, or a custom `--window`) now compares cumulative engine counters against the oldest compatible saved scan inside that window rather than only the immediately preceding scan. An intermediate scan taken a few hours ago with zero additional events no longer hides findings that occurred earlier within the selected window into **History**. When a pre-window scan from the same server uptime confirms that zero events occurred across the entire selected window, the finding is accurately placed in **History**.
- **Scheduled CI and Slack digest comparisons (`culprit digest`).** Daily and periodic scheduled digests now compare across Query Store 1-hour interval boundary jitter and retention-capped workload windows (such as a 2-day Query Store cap under a 7-day request) instead of falling back to *"No comparable previous digest"*. Undated since-startup lock escalations and counter findings with rates above 1/week stay in **Needs attention** on the first digest run or when no prior baseline exists, and `ChecksumFailures` page-corruption alerts are never suppressed by a zero counter delta.
- **Explicit `--since` digest baselines and legacy digest upgrades.** Passing `--since <scan-or-digest>` to `culprit digest` always seeds counter baselines from the specified baseline, and pre-`0.4.0` saved digests without `identity`/`measurement` envelopes upgrade cleanly for comparison.

## 0.4.1

### Fixes

- **DDL linter, auto-fix and editor quick fixes.** Preserves trailing `--` line comments when appending online DDL clauses (`ALGORITHM=INPLACE, LOCK=NONE`, `WITH (ONLINE = ON)`), handles PostgreSQL dollar-quoted strings (`$$…$$`, `$tag$…$tag$`), MySQL backtick identifiers, SQL Server bracketed identifiers and escaped quotes across multi-statement scripts, and deduplicates `unindexed-fk` index fixes. In the desktop SQL editor, applying a quick fix on an unindexed foreign key appends the new `CREATE INDEX` statement instead of replacing the `ALTER TABLE` statement.
- **CLI, SARIF and MCP `lint-sql` output.** Multi-file `culprit lint-sql` runs aggregate cleanly across `--format text`, `--format md`, `--format json` and `--format sarif` with accurate 1-based file and statement spans (including statements with backtick-quoted identifiers). MCP `lint_sql` now includes `summary`, `fix`, `fix_sql` and `verify` inline on transient DDL findings, and `plan_insights` records its `sql` argument in the MCP audit log.
- **Schema drift and provider collectors.** `culprit drift` now compares foreign-key `ON DELETE` rules (`CASCADE` vs `NO ACTION`), disabled/invalid indexes and index operator classes, and redacts literals inside partition bound expressions when exporting reports. SQLite catalog collection handles multiline index `ON`/`WHERE` clauses and word-bounded trigger events (`UPDATE` vs `UPDATE OF col_name`). PostgreSQL `explain --with-index` (`HypoPG`) strips `--` line comments before creating virtual indexes.
- **Query-log ingestion (`culprit-querylog`).** Fixes a slice boundary panic on short timestamp prefixes, recomputes observation window `first`/`last` bounds after filtering multi-database logs, and captures structured JSONL error events without durations.

## 0.4.0

### Added

- **Offline migration and DDL linter (`culprit lint-sql`, MCP `lint_sql`, SQL editor).** Lint `.sql` migration files or whole `migrations/` directories offline against a saved snapshot's table sizes, row counts, column types, indexes, constraints and active workload. Detects blocking `CREATE INDEX`, `DROP INDEX` and `ALTER TABLE` locks across PostgreSQL (`CONCURRENTLY`, `NOT VALID`), SQL Server (`ONLINE = ON`, `WITH NOCHECK`) and MySQL / MariaDB (`ALGORITHM=INSTANT`, `ALGORITHM=INPLACE, LOCK=NONE`), unindexed or type/collation-mismatched foreign keys, redundant indexes, table-rewriting column changes, and `DROP` or `RENAME` statements that break captured queries.
- **DDL auto-fix (`--write` and editor quick fixes).** `culprit lint-sql --file <path> --write` rewrites fixable DDL statements in place across one or more files or directories. The desktop SQL editor highlights unsafe DDL inline with squiggly underlines, hover cards and one-click **Quick fix** / **Apply all fixes** actions.
- **SARIF 2.1.0 output for CI and GitHub Pull Requests (`--format sarif`).** `culprit lint-sql`, `culprit scan`, `culprit findings`, `culprit analyze` and `culprit drift` emit SARIF 2.1.0 with stable rule ids and 1-based file/line locations for `github/codeql-action/upload-sarif`.
- **Virtual index verification (`--with-index` via PostgreSQL `HypoPG`).** `culprit explain --with-index "CREATE INDEX …"` (and MCP `explain` with `with_indexes`) creates zero-cost hypothetical indexes in a rolled-back transaction when `hypopg` is available, plans the query against them, and reports whether the planner uses each proposed index and how much the estimated cost drops.
- **Application call-site attribution (`file:line`).** Agent briefs (`culprit show`, MCP `finding`) extract application source file paths and line numbers from SQL comments (Marginalia, SqlCommenter, Rails Query Logs, and `path/to/file.ext:line` markers) and surface them alongside the SQL fix.
- **New checks and advisor guidance.**
  - `data-corruption`: reports page checksum and read failures (`pg_stat_database.checksum_failures`, SQL Server `msdb.dbo.suspect_pages`, MySQL / MariaDB corruption counters).
  - Partitioning and time-series storage: detects overflowing `DEFAULT` partitions, expiring range partitions with no future child partition, and large append-only timestamp-ordered PostgreSQL tables where a `BRIN` index (`USING brin`) fits better than a B-tree.
  - Foreign keys, primary keys and vacuuming: escalates unindexed PostgreSQL foreign keys when parent tables have non-HOT updates, flags narrow 32-bit integer primary keys on large tables (`narrow-pk`), checks per-table disabled autovacuum (`autovacuum_enabled = off`) and large-table scale factors, checks foreign-key delete rules and collation mismatches, and checks SQLite `PRAGMA foreign_keys = OFF`.
  - Write amplification and connection health: reports PostgreSQL `WAL buffers full`, MySQL `Innodb_buffer_pool_wait_free`, and aborted connection handshakes.
- **Richer schema drift and query-log formats.** `culprit drift` and timeline history now compare triggers, foreign keys (with `ON DELETE` rules), check constraints and redacted partition bounds. `culprit-querylog` auto-discovers `.jsonl` / `.ndjson` logs and parses OpenTelemetry JSON spans and structured logger envelopes (`pino`, `bunyan`, `slog`, `zap`, `tracing`, `logrus`).

### Fixes

- **Broad index seeks and bitmap rechecks.** `filtered-scan`, `non-sargable` and `leading-wildcard` now evaluate selective residual filters on broad `Index Seek` operators as well as full table scans. PostgreSQL `Rows Removed by Index Recheck` is included in `rows_read` even when no separate `Filter` is present.
- **Evidence provenance, database identity and cross-surface invariants.** Saved reports record typed source outcomes, measurement clocks, database identity (including canonical file path and Unix inode), plan facts, finding facts and refinement decisions. Cross-surface invariant tests verify that Report findings, Dashboard tiles, Index Advisor, Plan Insights, Agent Briefs, Digests, HTML/Markdown exports and SARIF output agree without contradiction or unredacted literals.

## 0.3.9

### Added

- Check coverage explains which checks had enough evidence, which were limited or unavailable, and what each provider cannot establish. Missing evidence no longer looks like a clean health result.
- SQL Server reports current database log and filegroup capacity, log reuse reasons, shared tempdb allocation, and identity and sequence limits. Growth settings remain distinct from actual filesystem headroom.
- PostgreSQL detects MultiXact age risks and near-limit sequences, and records archive failures, subscription errors and standby recovery cancellations with their own scope and reset dates.
- MySQL and MariaDB report auto-increment limits and shared redo buffer waits. MariaDB also reports Galera node readiness; metadata blocking and replication-channel visibility are clearer.
- SQLite reports per-index planner-statistics coverage, WAL file allocation, recognized structured SQL errors even without durations, and repeated statements within explicitly identified request groups. File allocation and repetition alone do not imply a fault.
- Plan insights explain deep pagination and measured broad partition access. PostgreSQL trigger timings appear separately from operator timing.

### Fixes

- Findings, health, dashboards, CLI and agent output keep historical counters, shared measurements and selected-window comparisons distinct. Recent untimed application errors retain their own dates even when a linked successful execution is old.
- Index advice respects unavailable schema evidence and distinguishes index visibility from write maintenance. Small or currently inexpensive queries retain structural scaling guidance.
- Query rewrites preserve NULL behavior, filtering and result semantics. Generic plans state their parameter and runtime limits; unknown memory usage stays unknown.
- Restricted PostgreSQL settings no longer abort a scan. Cleanup advice distinguishes catalog retention, application-row retention and ordinary recent writes; unresolved lock visibility is explicit rather than showing zero blocking.

## 0.3.8

### Fixes

- Query activity keeps its measurement period. Older complete scan intervals are dated explicitly; recent observed calls stay separate from lifetime totals and are shown as lower bounds when entries were evicted, without inventing a daily rate, average or workload share.
- Findings, plan insights and Index Advisor use the selected workload and current catalog consistently. Cheap or historical queries retain structural scaling concerns while executable index changes require supporting evidence; existing keys and unavailable definitions are accounted for.
- Cross-table OR filters share the same rewrite guidance across views. Rewrites preserve permissions, joins, duplicate handling and NULL behavior, and branch selectivity is checked before suggesting an index. Locking reads and writes are excluded from read-only rewrite advice.
- Upsert alternatives explain concurrency, isolation, retries and trigger requirements. Pool-reset advice preserves required session isolation, and historical outliers no longer justify changing logging for a fast replacement query. Small recorded I/O totals do not rule out historical storage delays or hidden trigger work.
- PostgreSQL storage distinguishes database data timing from server-wide WAL timing, records each source's own reset, and labels WAL syncs as flushes. Execution time is no longer labeled as measured waiting, overlapping timing is excluded from exclusive shares, and plan counts distinguish current queries from all captured history.
- SQLite virtual tables remain visible with their original DDL while module-owned storage stays out of schema recommendations. Missing modules preserve the remaining catalog, and index cleanup explains when it uses definitions without usage counters.
- Long text evidence, including statistics names, uses readable full-width rows in finding details and exports.

## 0.3.7

### Fixes

- Schema Columns and Indexes grids keep stable column widths, readable spacing and sticky headers. Long names truncate with their full value on hover, and index-position badges stay on one line.
- Expanded index usage stays inside the detail pane, with SQL and operations on separate lines. Index notes span the row instead of squeezing into the name column.
- Relations align their source, target and constraint details. Data preview controls wrap within the pane, and keyboard arrows scroll the focused grid without switching tables.
- Short windows keep the workspace and table tabs visible, including when many findings are expanded. Large captured-query counts fit their column.

## 0.3.6

### Fixes

- Findings distinguish needs attention, optional improvements, information and history. Opportunity counts, health colors, digests and exports use the same classification.
- Lock counter comparisons respect the selected time window and distinguish new waits from undated history. Quiet intervals alone no longer verify a fix.
- Query findings lead with measured time and its period. Index candidates need measured workload before offering creation SQL; saved plan statistics remain historical evidence.
- Counter and batching advice preserves application updates, returned values and transaction requirements. Writes through simple CTEs name their underlying table when known.

## 0.3.5

### Fixes

- Saved-file commands apply today's plan and health rules, matching scans opened by connection name.
- PostgreSQL planner cost defaults no longer imply a tuning problem. Saved SQL Server statistics warnings describe compilation-time evidence and ask for current diagnostics before recommending a change.
- Frequent calls no longer prove timer-based polling or a log flush per statement. Statistics maintenance and TOP updates name their real target; empty maintenance showplans no longer count as parser failures, and conditional SQL Server plans retain their own operators and measurements.
- Findings state the cumulative period beside database-wide daily averages, keeping it distinct from query figures measured between Culprit's scans.
- Plan-level warnings on SQL Server's own catalog no longer suggest application schema changes.

## 0.3.4

### Fixes

- Small positive health measurements stay visible: CPU averages such as 0.02275% display as 0.02%, and positive measurements below 0.01% display as <0.01%. Health tiles, resource charts, cloud charts and CLI readings use the same precision; recorded zero and unavailable measurements remain distinct.

## 0.3.3

Health reflects measured database activity and the selected period, with historical and shared counters clearly identified.

### Fixes

- Health shows measured database CPU use instead of grading the scheduling share of historical waits. Cache ratios, lifetime peaks, shared counters and normal version storage no longer imply current pressure on their own.
- Health samples, dated deadlocks and cloud metrics follow the selected period where the source permits it, with limited or cumulative coverage stated explicitly. Sustained resource warnings require enough measured data.
- Compilation counts and timings come from the selected database's Query Store. Retained compilation history is kept separate from runtime windows; unsupported prorated estimates in older scans are withdrawn.
- Query, table, storage, replication and health indicators follow the same assessed findings. Brief queues, old shared averages, bulk reads, inactive bounded replication slots and transient idle transactions no longer receive independent alarming colors.

## 0.3.2

Findings, fixes and plan explanations now use the same evidence across the desktop app, CLI, agent briefs and exports, including when a saved scan is opened again.

### Fixes

- **Recent workload is measured consistently.** When enough scans are available, rates, averages and shares on sources with running totals use what Culprit's own scans measured. Other figures name their counting period. Bursts, occasional jobs, statements that ran once and statements that stopped running are described and ranked for the work they actually did.
- **Plans keep their own measurements.** A captured plan is compared with its own variant's runs, where available. Plans opened in the app retain the measurements from that scan when another scan, connection or workload window is opened, including side-by-side comparisons.
- **Estimates stay estimates.** High page reads alone no longer imply a wrong row estimate or justify statistics, index or forced-plan changes. A residual filter asks for actual row counts and IO before choosing a fix. MySQL's sampled LIMIT values and fixed selectivity guesses no longer justify an index from grouped statement totals.
- **Index advice follows the evidence.** Covering columns are preserved, newer requests on the same keys remain active, unique-key equality lookups do not demand a statistics refresh, and duplicate causes are merged. Statements that stopped running and tables that are gone get no new index of their own.
- **Fixes and verification agree.** Agent briefs identify where each chosen change belongs: application code, a migration, maintenance or database settings. Diagnostic fixes gather evidence first. Verification compares new runs or counter increases after the change, and distinguishes fewer calls, cheaper runs, insert throughput and changes to stored data.
- **Engine-specific guidance is corrected.** PostgreSQL JIT advice respects unknown settings and application overrides. MySQL and MariaDB temporary-table advice distinguishes session limits from shared memory, explains when application connections pick up changes, and does not promise a grouping index removes an aggregate sort. SQL Server planning advice recognizes explicit RECOMPILE hints, and merged lock findings retain each statement's own wait time.
- **SQLite index SQL works in the right schema.** Generated CREATE INDEX statements qualify the index name, preserving quoted names, uniqueness, key order and partial filters. VACUUM guidance includes the temporary disk space it can need.
- **Exports handle unusual text safely.** Database names cannot end comments in generated fix SQL, LIMIT values cannot bypass literal redaction, and non-ASCII text no longer causes a panic in text helpers. Number formatting agrees between Rust and the app.
- **The browser demo stays current.** Saved demo findings, dashboards, index advice, plan insights and share exports are refreshed together with the analysis that produces them.

### For developers

- Golden readings and rules checked across every demo fixture cover findings, briefs, plan explanations and browser output, so an intended fix also checks what users read elsewhere.
- Provider example executables have engine-specific names, fixing output-file collisions in Windows workspace builds. The demo setup commands use the new names.

## 0.3.1

A new connection starts with the engine: pick it, then paste its connection string, or choose the file for SQLite.

### New connection

- **The engine first.** Pick SQL Server, PostgreSQL, MySQL / MariaDB or SQLite. The box that follows is that engine's, with its own example and the formats it reads; SQLite gets a path and **Choose file…** instead of a connection string. The engine you last connected with is picked next time.
- **Your pick settles what the text doesn't.** A bare `host:port/database` on any port, or a .NET connection string such as MySQL's `Server=…;Uid=…`, is read as the engine you picked instead of guessed from the port. A text that names its engine, like a `postgres://` URL or a `.db` path, switches the pick and says so. A connection string pasted before you pick anything picks its engine.
- **What was read, before you connect.** The form shows the user, host, port and database it read, never the password, or that Azure SQL signs in with your az login. User and password fields appear only when the string has none. Enter connects and Escape cancels.
- **SQLite files get a name you'd choose:** `shop/db/production.sqlite3` becomes `shop-production` and `Chinook.db` becomes `chinook`, instead of the whole path.

## 0.3.0

SQLite joins SQL Server, PostgreSQL, MySQL and MariaDB, as a preview. And every check, plan insight and dashboard tile was reviewed again for findings the statistics don't support: 122 reviewed, 87 fixed, each with a test.

### SQLite (preview)

- **Point Culprit at a `.db` file.** In the app, choose **SQLite file…** on a new connection. In the CLI, run `culprit conn add app --url db/production.sqlite3`; a path ending in `.db`, `.sqlite`, `.sqlite3` or `.db3` is enough. Nothing changes in your application: no extension, hook or driver.
- **Safe beside a running app.** The file is opened read-only: no writes, and no lock beyond a read. Its one long read, the page sizes from `dbstat`, is bounded so the application's writers never wait on it: files up to 4 GB in WAL mode, 128 MB with a rollback journal. Row counts come from that read or from `sqlite_stat1`, never from `COUNT(*)`.
- **Your framework's log is the query history.** SQLite records no statements, so Culprit reads the log your framework already writes: Rails, Django, Entity Framework Core, Phoenix/Ecto, or JSON lines. It finds the log beside the database or in its `log` folder, and never pairs a database with another environment's log. It then ranks statement shapes by the time the log measured. You can also pick the log: **Add query log** in the app, `culprit conn set <name> --query-log <file>`, or `--query-log <file>` for one scan. Only statement shapes, with literals removed, reach the report.
- **What it finds:** unindexed foreign keys, duplicate indexes, missing planner statistics (`ANALYZE`), and a large freelist (`VACUUM`). It also finds the indexes SQLite builds for itself on every run because none fits, with the `CREATE INDEX` that builds them once; the index advisor ranks them by the time of the statements that need them. The journal mode is shown but not judged, since only your application knows its concurrency.
- **Plans:** `EXPLAIN QUERY PLAN` is drawn as a plan. Insights point out the indexes SQLite builds on every run and, for statements from your log, filters no index can use (a function around the column, a leading wildcard, `NOT IN`). SQLite's plans carry no row counts or costs, so scans and sorts are shown, not weighed. Paste the sqlite3 shell's output into Plans or `culprit plan show`.
- **What it can't show:** SQLite keeps no usage counters, sessions or waits, so those views say why they're empty instead of showing zeros.

### Fixes

- **Shares of time account for how long a plan was cached.** On SQL Server without Query Store, each cached plan counts from its own compile. A plan cached for a month no longer looks like 90% of database time next to one compiled an hour ago.
- **Server-wide numbers aren't graded as your database's.** The compile ratio, memory waits since startup, connection churn, a busy MySQL server's row-lock waits and other databases' logical replication consumers are reported as the server's, not graded against the database you scanned.
- **Severity needs an amount everywhere.** JIT, missing histograms, WAL volume and read lock waits need about a minute a day, as other time-based findings do. Deadlocks are graded by how often they happen, a failing query needs ten unfinished runs a day for High, and an unstable query needs at least three slow runs.
- **Index advice only where an index can seek.** No advice comes from an `OR` across columns, `<>`, two columns compared, arithmetic, or a cast such as `created_at::date = $1`. None names an optimizer-internal column (`Opt_Bitmap1005`, `Expr1003`). Neither MySQL's fixed 10% guess nor PostgreSQL's default selectivity counts as an estimate. A hash join that matches a tenth or more of the rows it reads gets none either, and pruned partitions and columnstores are skipped.
- **Session statements aren't your app's work.** `BEGIN`, `COMMIT`, `SET` and a pool's `SELECT 1` are no longer "the app is polling" or N+1 loops. A pool's `DISCARD ALL` is named as such, with the fix pointed at the pool.
- **Regressions need a real baseline.** A plan regression needs a 20-run baseline and more CPU or reads per run, not just longer waits. A cold cache right after a restart is Low until a day has passed. Parameter sensitivity is graded on the slow calls' extra time, and SQL Server 2022's per-range plan variants aren't read as one plan reused.
- **How long counters have counted is read carefully.** SQL Server index counters reset by AUTO_CLOSE, a restore or a failover are dated as such. PostgreSQL uses the earlier of its shared resets. MariaDB's user statistics count from when they started, so turning them on doesn't make every index "unused" at once. "Barely read" needs a week of counters, like "never read".
- **Maintenance advice that fits the cause.** Dead rows a vacuum couldn't remove now blame what holds them back, not "vacuum it now". Stale statistics respect the table's own analyze trigger. Aurora, AlloyDB and Neon aren't told to raise `max_wal_size`, which their storage manages.
- **Fixes that hold where they run.** MAXDOP on SQL Server 2014 and older uses the server option. Turning on the slow query log never raises `long_query_time`. `shared_buffers` advice needs a hit ratio under 95% and leaves the size to you. AlloyDB, Neon and Supabase get their own settings controls, and buffer pool advice no longer says "parameter group" on Azure or Google.
- **Plan insights read the plan more carefully.** BitmapAnd, BitmapOr and BRIN bitmap scans aren't misestimates. A fixed ranking weight isn't shown as a share of the plan. Sorts are weighed by measured time, and a function in a seek key counts once per seek. `NOT IN` advice needs the statement to say `NOT IN`. A conversion "stops index use" only when SQL Server's seek warning says so.
- **Dashboard tiles agree with the checks.** The deadlocks tile counts only this database's dated deadlocks. Database time is Watch only at a minute a day. Query Store 90% full under AUTO cleanup isn't a warning. Health drops grades from ratios minutes after a restart, lifetime totals and old peaks. Health squares show the worst first, then the healthy ones. Without query history, the indexes tile doesn't claim no new indexes are needed.
- **Findings rank by severity, then impact.** A Low finding with a big share of a quiet database's time no longer tops Medium ones.

### CLI

- **`culprit sources`** lists what a scan reads on each engine, and which checks each source unlocks.
- **`--query-log <file>`** on `conn add`, `conn set` and `scan`, for SQLite.

### For developers

- **Sources:** each provider declares what it reads in `src/sources.rs` and reads it through one rule: a failing source becomes a note and a locked capability, never a failed scan.
- **Checks:** each check is a type in a file of its own, listed in its area's `CHECKS`. A test fails when a check is written but never listed.
- **One file per engine and per platform:** `EngineSpec`, `Dialect` and `Platform` replace matching on names. A new query-log format is one module in `culprit-querylog`.
- **`docs/ARCHITECTURE.md`** says why the code has this shape, measured against the alternatives.

## 0.2.9

### Safety

- **On PostgreSQL, Culprit's own reads can't be redirected.** A scan's sessions now resolve names in the catalog only (`search_path = pg_catalog, pg_temp`), whatever search_path the database or a role sets, so a schema someone else controls can't stand in for a catalog view or function while Culprit reads statistics. Plans still use the database's own search_path, as the statement's author ran it.
- **Plans fetched on demand follow the same rule as a scan.** Opening a query's plan from a report (in the app, with `culprit explain --query-id`, or through the agent tools) and showing a live session's plan now plan, for a login with more than `pg_monitor`, only the login's own copy of a statement; another role's is refused with the reason and how to get it.
- **"More than pg_monitor" is read more carefully**: both the role a login acts as and the one it logged in as (a `role` setting can make them differ; a login acting as a shared role calls no statement its own), owning the database, and EXECUTE on functions neither PUBLIC nor `pg_monitor` can run (such as `pg_read_file` granted on its own). An extension's functions count as trusted only when a superuser or the login owns the extension. Before PostgreSQL 14, with `pg_stat_statements.track = all`, such a login plans nothing: statements other roles' functions ran on its behalf are recorded as its own.

### Fixes

- **PostgreSQL 12–15 recover from an interrupted plan**: a prepared statement left behind by a failed plan no longer stops every plan after it.

## 0.2.8

Every check, plan insight and collector was reviewed for findings the statistics don't support. Findings are fewer, quieter on quiet databases, and each says only what the scan measured.

### Fixes

- **A report is about the database you scanned.** Deadlocks, the transaction holding up cleanup, plan-cache statements and pending memory grants come from this database only, never from another tenant's on the same server or pool. Signals the server keeps for all its databases (InnoDB's history length, Azure's shared compile and login counters) are said to be the server's and aren't graded as this database's.
- **Severity needs an amount, not just a share.** Every finding about query time (heavy queries, regressions, parameter sensitivity, spills, plan warnings and insights, SQL Server's tuning advice) needs about a minute of database time a day for Medium and ten for High, so a query that takes 40% of a quiet database's time, seconds a day, is Low. A regression that began this morning is rated over the hours since, not diluted by the week before. A chatty statement is Medium only at 60K round trips a day. Quiet databases now show mostly Low findings.
- **Parameter sensitivity is found when several fast plans share the calls.** A statement whose sub-millisecond plans together carry most calls, beside a slow plan still in use, is reported even when no single plan has half of them or an older slow plan has stopped; forcing a plan is offered only when one serves most calls on its own.
- **"Never read" needs a week of counters.** Unused, overlapping and over-indexed findings and the index advisor's clean-ups wait until the usage counters have counted a week, and the advisor says why its list is empty until then.
- **No daily rates from a few minutes of data.** A threshold on a rate needs an hour of history, and "a day" needs 20 hours, unless the count is already past the daily bar. Pressure counted since the server started (THREADPOOL, row-lock waits, connection peaks) is a total with "since" wording, at most Medium.
- **Index advice the database agrees with.** Widening an index keeps it UNIQUE, keeps its filter, key order and ONLINE, and is never offered for a primary key or a clustered index. A disabled or invalid index is brought back rather than built twice. PostgreSQL partitions are judged at their parent, and an index with another operator class (`text_pattern_ops`) isn't a duplicate. An index is suggested only where a scan keeps at most a tenth of the rows it reads.
- **Plans tell the story of the plan in use.** A regression needs the slow plan to have replaced the fast one. Plans used side by side are parameter sensitivity, and SQL Server's own recommendation to force a plan is folded into that query's finding. Estimates are compared per run, and never for an operator that didn't run or that stopped early under a `LIMIT`/`TOP`. A plan insight is more than Low only when the plan does real work.
- **Settings advice holds where it runs.** On RDS, Aurora, Azure and Cloud SQL the fix names the platform's control instead of `ALTER SYSTEM` or `SET GLOBAL`, and no suggestion lowers a setting below today's value.
- **MySQL and MariaDB writes are writes.** A busy single-row `INSERT` is a row-by-row write, not a poll that finds nothing. Rows changed are counted apart from rows sent, and index writes at the table.
- **PostgreSQL counts each statement once**, even when several roles run it, and after a statistics reset it reads row counts from the planner until the next vacuum or analyze. How long its counters have counted comes from PostgreSQL itself (the last reset, or when it last discarded statistics after a crash or restore), never from the server's start time, so an index isn't "never read in a week" days after a crash.
- **MySQL's possible keys are matched by their columns.** In a join, an index counts for a filtered column when it leads with it, by the catalog, not when its name happens to contain the column's.
- **Replicas and standbys aren't reported as lagging or broken when they're only idle or delayed on purpose.** A configured apply delay isn't lag, and a quiet primary's standby is caught up.

### Safety

- **Planning never lends your privileges.** To estimate a statement, PostgreSQL's planner runs the functions it reaches with the privileges of whoever plans it. Culprit now makes every plan in a read-only transaction that is rolled back. A login with more than `pg_monitor` (a superuser, an RDS master user, an Azure admin) plans only the statements it ran itself, and none while functions or operators written by other roles are in reach; the scan says what it left out and how to get those plans: a login with only `pg_monitor` and `SELECT` on the tables plans them all.

### For developers

- **The analysis is a pipeline: prepare, detect, refine, rank.** Checks, prepare steps and refine rules all plug in from outside without forking, and every provider records what its sources could read in one `Coverage`. `docs/ARCHITECTURE.md` maps the code and lists the evidence rules a check must follow.

## 0.2.7

### Fixes

- **A conversion the query writes isn't a type mismatch.** SQL Server warns about every `CONVERT` that may sway a plan, including ones in a select list (`CONVERT(varchar(36), id)`). Culprit read those as an application sending the wrong parameter type and advised switching to varchar. Now only a column SQL Server converts implicitly, to compare it with a value of another type, is a mismatch: in findings, in the plan's insights and in its warnings. One rule, shared by all three.
- **A statement that ran once isn't a pattern.** On every engine, findings that rest only on statements that ran once in the window (an export, a backfill, a query someone ran by hand) are Low, rank low and say so first, with "re-scan later" as the first step. One run is no longer called "stopped running, likely changed by a deploy", and the index advisor doesn't suggest an index for it.
- **No index advice where an index can't help.** When a heavy query's time goes to a scan whose filter keeps more than a tenth of the rows, the advice is to read fewer rows or columns, not to add an index: the same bar the index advisor, filtered scans and plan insights use.
- **"Ran once", not "ran 1 times".**

## 0.2.6

### App

- **Screenshot the view you're looking at.** The camera at the right end of the top bar (or *Screenshot this view* in ⌘K) copies the workspace as a PNG, ready to paste into a chat or a pull request: the top bar and the view, never the sidebar with your connection names. The window takes the picture itself, so it is exactly what's on screen, scroll positions and theme included, at the screen's full resolution. Nothing is saved to disk. macOS for now.

## 0.2.5

### Findings

- **Tables whose rows are mostly large values are found on their own.** A table of 256 MB or more whose rows average 16 KB or more, most of it in pages kept apart from the rows (SQL Server's LOB pages, PostgreSQL's TOAST), is a `large-rows` finding: how big, how many rows, how much of it is large values, and the columns that can hold them, from the catalog without reading any data. It's raised when statements read or write whole rows thousands of times a day (they're listed), when the table grows fast since the previous scan (how much a day), and at 10 GB. The fix says what usually helps: read only the columns a statement needs, keep values many rows repeat in one place, clear values a row no longer needs, check how long deleted rows are kept, and compress what must stay.
- **The schema view shows a table's average row** and how much of it is large values.

### Fixes

- **Row counts on SQL Server without VIEW DATABASE STATE are no longer multiplied for tables with large-value columns.** The catalog-only read counted each table's rows once per kind of page it has (in-row, LOB, row-overflow), so such a table showed up to three times its rows.

## 0.2.4

### Fixes

- **Lock escalations say whether they're new.** SQL Server counts them from when it started and keeps no time for each, so a count from last week read like today's. Each scan now compares with the scan before it, and a scheduled digest with the digest before: escalations since then are High and say how many and since when; a count that hasn't grown is Low and says these are history, none since the previous scan. Without an earlier scan the finding stays High and says when the count began. The fix adds an Extended Events session that keeps the next escalation with its statement, which SQL Server doesn't record otherwise.
- **SQL you run from Culprit no longer shows up as your application's workload.** Culprit now marks every statement you run, measure or change from the CLI or the app's SQL editor as its own, the way it marks the statements it reads statistics with, so Query Store's copy of them stays out of Top queries and Queries; what you wrote and what you get back are unchanged.
- **Missing-index findings name the queries that asked for them**, and when an existing filtered index would serve them if the query used its literal (`is_deleted = 0` rather than a parameter), say so instead of suggesting a new index. When it would serve them only in part, what's left is an index filtered the same way, never one keyed on the filter's column.
- **Rebuilding a filtered index to include more columns keeps its filter, and is suggested only for queries that ask for the rows it holds.** The suggested `DROP_EXISTING` statement left out its `WHERE`, which would have turned it into an index on every row; queries that don't fit the filter, or that Culprit can't show, now get an index of their own.

## 0.2.3

### Fixes

- **On Azure SQL Database, Health no longer turns red over another database's load.** Page life expectancy, batch requests and the plans-compiled ratio come from the performance counters of the server process behind the database, which an elastic pool shares among all its databases. They're now labelled "(whole server)" and shown for context only. The database's own figures from Azure take their place, graded: its storage I/O against its tier's limit over the last hour (with the peak), and its memory in use.
- **Page life expectancy says what it means**: how long a page stays in memory once read. Five minutes or more is healthy; under a minute means pages leave memory soon after they're read, often because of large scans.

## 0.2.2

### Fixes

- **A scan of a filtered index is no longer called a read of the whole table.** A queue polled through an index filtered to its pending rows scans that index, which is usually nearly empty, but the plan reports the whole table's size alongside it, so the filtered-scan and forced-plan checks reported a full read of the table, as High. They now count the rows such a scan reads. Any other scan is still taken at the table's size, so a scan under a TOP that the optimizer expects to stop early is still caught.

## 0.2.1

### Digest

- **`culprit digest` lists the queries that used the most database time** over the window, five by default (`--top-queries N`, 0 leaves them out): what each does, its statement on one line with literal values redacted, the tables it names, its share of database time, runs and average time, and the findings about it.
- **The index advisor's plan is in the digest**: indexes to create (table, keys, includes, why, and the CREATE statement) and to drop or fold into another (unused, duplicate, overlapping, with size and why), Azure SQL's own recommendations included, capped by `--top` with totals for each.
- **Deadlocks are in the digest**, grouped by pattern on the same tables: how many, the latest, how many since the previous digest, the two statements, the lock modes and the fix. When they can't be read, the digest says why instead of reporting none.
- **A scan reads deadlocks over its whole window**, a day at least, so a two-day scan reports two days of them.

### Fixes

- **Microsoft Entra ID sign-in shows one code, once.** Opening a connection asks for a token from several places at once (the report, the dashboard, live polling); each started its own device-code sign-in, so the code on screen kept changing while you typed it, and the sign-ins left waiting held their requests for up to 15 minutes. They now share one sign-in and its token. A sign-in that fails or that you cancel isn't reopened by polling for a minute; `az login` still works straight away.

## 0.2.0

### Updates itself

- **The desktop app keeps itself up to date.** Once a day, in the background and never at start-up's expense, it checks for a newer release and offers it at the bottom of the sidebar. It downloads the update, verifies its signature against the key built into the app, installs it, and restarts into it when you choose. The command palette checks on demand and turns the daily check off.
- **`culprit update` updates the CLI** to the latest release, checking the download against the release's SHA-256 sums. `culprit update --check --json` tells an agent whether a newer release is out. The CLI never checks on its own: an agent that runs `culprit scan` doesn't trigger a network call it didn't ask for.
- **Releases ship signed update packages** for macOS, Windows (the installer), and Linux (the AppImage and the Debian package, each updating itself), plus the bare CLI binaries.

0.1.8 and earlier don't have the updater: install 0.2.0 once by hand, and later releases arrive by themselves.

## 0.1.8

### Findings that match what the database says

- **Lock escalations have their own check, and every escalation is High.** Escalation *attempts*, which SQL Server logs on its own even on idle tables, no longer raise findings.
- **Unused indexes account for their age.** An index that may be less than a week old isn't called unused, overlapping or cleanable, and the schema view says it may be new instead of "never read".
- **Automatic tuning reads as it is.** Plan corrections SQL Server already applied (Verifying, Success) no longer show as suggestions. Forced plans are listed (forced automatically or by hand, since when, and whether the query still runs) with the SQL to unforce them, and a forced plan that scans a large table an index could seek is its own finding.
- **Azure SQL Database's index recommendations show up**, create and drop, with Azure's score and script, merged into the matching missing-index finding.
- **Deadlocks on Azure SQL Database**: `culprit deadlocks` reads the database's deadlock telemetry, which a database user can read.

### Windows in hours

- `--window 6h`, `90m`, `2d` or `1d12h` on `scan`, `dashboard` and `waits`. The app's window picker adds Last hour and Last 6 hours.
- The headline keeps the window you asked for, and says when Query Store's hourly intervals make it cover more.

### App

- **Plan insights copy as Markdown**, all at once from the Insights header or one at a time, with the statement, the fix and how to verify it: ready for a pull request or a coding agent.
