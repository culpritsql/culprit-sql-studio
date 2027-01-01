# Background collection and analytical delivery

The collector reads database observations, seals a local capture and publishes to an analytical
destination. Warehouse uses independent credentials to verify archived evidence and replay
supported diagnoses without connecting to the source database.

```text
Scheduled read → provider session → committed capture in the local outbox
                                  → native originals in recovery storage
                                  → analytical rows and publication record

Archive reader → published rows → verified originals → replayed report
```

| Task | Start here |
|---|---|
| Set up the first collection | [Configure and validate](#configure-and-validate), [recovery storage](#recovery-providers) and [identity and probes](#identity-storage-and-probes) |
| Choose a destination | [ADX](#adx-delivery-modes) or [ClickHouse](#clickhouse-deployment-and-durability) |
| Decide what to read | [Database and shared subjects](#database-and-shared-subjects), [PostgreSQL](#postgresql-source-coverage) and [other providers](#other-provider-source-coverage) |
| Explain a problem | [Automatic diagnoses](#automatic-diagnoses), [activity episodes](#activity-baselines-and-diagnostic-episodes) and [local captures](#investigate-a-committed-capture) |
| Read an archive | [Desktop](#desktop-archive-connections), [browser](#browser-archive-viewer), [agent tools](agents.md#mcp-server) and [table contracts](#tables-and-analytical-reads) |
| Restore a failed deployment | [Recovery and activation](#recovery-and-activation) and [packaging checks](#container-image-helm-chart-and-offline-packaging-checks) |
| Extend a collector | [Component ownership](#components-and-ownership), [the service graph](ARCHITECTURE.md#native-service-graph) and [crate dependencies](DEPENDENCIES.md) |

## Delivery choices

Remote delivery supports ADX and ClickHouse through one shared preparation, verification and publication path.
Private Azure Blob or S3 storage retains native recovery evidence through the same conditional-object protocol;
ADX defaults to queued ingestion using temporary storage and queues supplied by ADX. An explicit Event Grid mode
uses a separate Azure ingestion-ready container and Event Hubs. The actual managed ingestion routes,
cloud permissions, private networking, retention-scale costs and production source-load budgets
require live qualification. The deployment example starts with **zero replicas**. Its resource requests and cadences
are starting configurations, not measured capacity claims.

A [ClickHouse source](providers/clickhouse.md) can publish operational captures to ADX or ClickHouse. Its database connection, permissions, native query IDs and retention belong to the monitored source. Configure recovery and the warehouse destination independently.

## Automatic diagnoses

Configured [warehouse queries and alerts](warehouse-queries.md) bind one existing archive namespace and expose
approved resource labels, recorded incident heads, findings, changes and explicit coverage/freshness status.
Generation/deployment is explicit; warehouse helpers contain no diagnostic rules or source database reads.

The collector runs the existing pure analysis engine on sealed captures and sends its answers through the same
verified delivery path as the original telemetry. This local analysis adds no database queries.

For ClickHouse, the operational schedule can trigger `clickhouse.recorded-execution` when a successful slow query spills a sort, aggregation or join to temporary storage, or records a material worker, CPU-slot or internal lock wait. The follow-up reads the same node and terminal query record. A scheduling failure or deadlock-avoidance exception also qualifies, and so does an asynchronous insert or a materialized view that failed, or a view that was slow. [ClickHouse evidence and thresholds](providers/clickhouse.md#background-telemetry-and-focused-investigations)

A MySQL or MariaDB statement-counter schedule can identify a digest whose recorded time per execution regressed. Culprit compares two adjacent windows on the same database, server process, observed read/write role and digest entry. It requires at least 20 baseline calls and 10 recent calls, a doubling of the mean, and an increase of at least two milliseconds per call. When available, the incident shows rows examined, sort merge passes and disk temporary tables for both windows. A change in disk-table count supplies evidence of temporary work. Identifying a specific slow operation or changed plan requires evidence from an execution. The incident retains all three original receipts for archive replay. A missing digest, reset, ambiguous entry birth, or a read that didn't get to its end interrupts the comparison. A digest that is listed counts in full, even if the read had no room for others.

Two complete replication captures within an hour can show growth in retained PostgreSQL WAL or sender replay distance, an undelayed MySQL or MariaDB channel's lag, MySQL Group Replication queues, or Galera node queues. Culprit retains both row references and their acquisition times in the archived change. Coverage, owner, process lifetime and native subject must agree. The change identifies the affected replication component. SQL attribution requires additional evidence.

| Table | Contents |
|---|---|
| `CulpritIncidentsV1` | Recorded incident updates, victim summary, who and what took part with which SQL, who waited for whom, how far the cause is known and why, what was seen and what is only possible, how much it cost, developer action and verification |
| `CulpritFindingsV1` | Ranked findings from supported original query history or Settings captures, with exact input references and explicit check coverage. Who or what is responsible stands in the same columns as in an incident, and a share stands with both amounts |
| `CulpritChangesV1` | The shared change-event contract; unavailable comparisons remain explicit in output coverage |

An observed blocker, a reported task holder and a memory reservation contributor retain their different native
roles. Current SQL remains a candidate when the evidence cannot establish the statement that acquired a resource.
Database-reported client labels remain claims from the database, rather than verified application ownership.

Pending analysis and its selected context survive local restart. The worker verifies every available selected
original through the existing canonical reader, keeps acquisition clocks separate, and records missing or
unqualified context. A fully retrieved capture does not establish complete native coverage. Zero findings retain
the check assessments and limitations; missing evidence cannot become a healthy verdict.

Another version of Culprit, or one with other engines, takes over what waits. It selects the context again and makes each
analysis by its own rules, with all its tries. If an older version comes back, it makes only the analyses that it hasn't
made before.

Local analysis continues in delivery-only mode and while native collection is fenced. Its cumulative allowance is
100,000 rows, 64 MiB of verified inputs and 30 seconds; each output is limited to 16 MiB. These limits govern local
files and CPU. They do not increase a source query budget. Settled analysis failures remain separate from native
collection and delivery, with pending counts and a durable failure watermark in the health metrics.

Tables, indexes and other catalogs only support an analysis. One that doesn't fit in what is left of the allowance is
left out, and so are its older versions. The analysis then says that evidence was left out, and checks that need that
catalog count as not assessed.

A finding or an incident that can't be saved costs only itself: one that is larger than 256 KiB, or has a number that
isn't finite. If an analysis finds more than 4,096 rows or 16 MiB, it keeps the worst incidents and findings. In each
case it says how many it left out, and names the checks of the findings.

List published database observations using the independent warehouse and recovery credentials in an evidence
configuration:

```sh
culprit resources --config evidence.json --json
```

Resource names and selectors come from authenticated original metadata. The result retains acquisition times,
native source coverage and distinct member/incarnation observations. Pagination and unavailable originals remain
explicit; this is an archive view, not a configured inventory or a current-health claim.

To investigate a database around a time:

```sh
culprit resources --config evidence.json --json
culprit incident orders --around 2026-11-21T02:15:00Z --config evidence.json --json
```

The name is the one of the connection. The warehouse looks it up in the newest analysis of each database. If no
connection has it, Culprit compares the database's own name in the newest capture of each one. A name that is missing,
that means several databases or that can't be checked completely is refused. The search and the read of the incidents
share one deadline and one read allowance, and no page or phase starts a new one.

This selects a ten-minute window and resolves published incident revisions and their exact original evidence across
captures. It does not resolve source credentials or open a database provider. Read gaps and selection limits remain
explicit; incomplete discovery returns exit code 2. An incident is shown from its row in the archive. The read also opens
the private originals that it has room for, at most eight, and says when an original can't be read or says something
else than its public copy. The lower-level per-capture commands below remain available for
inspecting individual evidence families.

`culprit window` answers for a longer time. Its first page begins with the worst case, and a line says how many cases of
the window the page leaves out. If a read reaches its limit, the page has what was read until then and says so. To go
on, pass `next` and `request.as_of` of the JSON output to `--cursor` and `--as-of`. Culprit says that nothing was found
only if every analysis of the window has fully arrived.

After an update, the new rules analyze again what the collector still has, so two versions can have judged the same
read. For each check, the answer of this installation's rules counts then. A finding that only the older rules made is
gone if the new ones judged its check, and it stays if they couldn't. A case that both found counts as one reading.

If you ask for an hour that has just ended, its query history can still be on its way to the warehouse. The answer then
says up to when the history has arrived and when the next part usually comes. Culprit takes that time from the newest 24
intervals of this database: nine of ten were there as fast. If that time has passed, the answer calls the part late, and
it is worth checking the collector if it still doesn't come. ClickHouse doesn't record when a row arrived, so there the
time is the one of the collection, and the part can come a little later. If there is no analysis of the window at all,
the answer says whether its data is there without one, or from when the newest data of the database is.

To see what may cause trouble later, ask for several days:

```sh
culprit window orders --from 2026-11-14T00:00:00Z --until 2026-11-21T00:00:00Z --warnings --config evidence.json
```

An early warning is a finding about something that works today, such as a file that will be full in three weeks. This
view lists each one once, from the analysis that found it last. A warning is left out when a newer analysis ran the
same check with everything it needs and didn't find it again. If nobody analyzed the window, the answer says so and
doesn't call the database healthy. The archive page has the same list under **Read early warnings**, and agents get it
with `view: "early-warnings"` of the `window` tool.

`--workload` also shows what was measured: the statements of the window with their totals, the activity, waits, storage,
jobs and deadlocks that were read in it, and the tables, indexes and settings that were known when the query history was
read. It reads the whole query history first, because a part of it would give wrong totals. If that alone doesn't fit
into one answer, the command stops with an error, and a shorter window helps. After it come the worst cases, the catalogs,
and then every other kind of read in turn, the newest first. When the limit is reached, the answer has what was read until
then, says so, and the exit code is 2. The view has no pages, so choose a shorter window to see the rest. Agents get it
with `view: "compatible-workload"` of the `window` tool.

### Desktop archive connections

Open **Archives** in the sidebar without opening a database connection. Add an ADX or ClickHouse
endpoint and database, then select the corresponding Blob or S3 original-evidence location. Warehouse and recovery
credentials have independent names; Azure CLI roles can select different tenants. ClickHouse passwords go into
the operating-system keychain. Archive metadata is saved separately in `warehouse-connections.toml`.

Choose a published database observation and a UTC time to inspect its retained incidents and revision history.
Optional acquisition bounds narrow resource discovery; they do not replace independently recorded native clocks.
The view shows who and what took part, with the client that the database reported, their statements and who waited for
whom. It says of each statement what it may be used for. Coverage details start folded. Missing or incomplete evidence remains explicit. Reads use the same
bounded evidence service as CLI and MCP and never fall back to a production connection.

### Browser archive viewer

Run `culprit-archive-web --config evidence.json --ui-dist app/dist` to serve the read-only viewer at
`http://127.0.0.1:8080`. Use `--bind` to choose another listening address. On a loopback connection the viewer
accepts `localhost`, `127.0.0.1` and `[::1]`, with or without the listening port. On other connections, direct
HTTP access uses the socket's destination IP and port. These rules also apply to `GET /healthz`, which returns
health information without requiring sign-in.

For a DNS name, mapped port or reverse proxy, pass the browser's exact public origin, including its scheme and
any non-default port. Repeat `--public-origin` for additional origins. For example, a TLS-terminating proxy
can forward requests to this loopback listener.

```sh
culprit-archive-web --config evidence.json --ui-dist app/dist \
  --public-origin https://archive.example --require-auth-header X-Forwarded-User
```

Configure the trusted proxy to authenticate the user, strip any client-supplied identity header, and set that
header itself.
Restrict access to the backend listener to that proxy. The viewer checks only that the configured identity
header has a nonempty value. A non-loopback bind requires `--require-auth-header` or the explicit
`--allow-unauthenticated-network` override.
An authorised archive caller can see which database engines the deployment admits.

If the proxy preserves `Host`, the viewer checks the public hostname itself. A proxy that rewrites `Host` to
the viewer's direct address and port must accept only its intended public hostnames before rewriting.
The viewer sees only the rewritten `Host`, so when a navigation or same-origin read omits `Origin`, a request
through an attacker-controlled name pointing to the proxy looks the same as one through an intended name.

Every request needs an accepted `Host`. When a request uses an absolute URL, its authority must agree with
that header. A browser's `Origin`, when present, must match a configured public origin or the direct HTTP
origin for the received `Host`, including the effective port. The viewer ignores forwarded host and protocol
headers. API clients should send `Content-Type: application/json` on every POST.

### A statement that needs much more than usual

Each hour of Query Store is ranked by itself, without a live sample. The statements with a large share of the run time or
of one kind of wait are findings. One of them opens an incident only if all of this is true for one complete hour:

- It had at least 25% of the recorded run time or waits of that kind, and at least 6 minutes of it.
- That is at least twice as much as in its highest hour of the 24 hours before. Hours in which an incident of the
  statement was open aren't normal, so they don't count here. Culprit must have read three of the others. For a statement
  that had none of it, 20 of the 24 are needed. The three from 22 to 24 hours before must be among them, because a daily
  job ran in one of these. An earlier hour can have work of a statement without a known text. It counts as if it could be
  this statement's own, unless the server named it with another hash.
- It isn't a planned job. A job comes at the same time, so Culprit looks for about as much work one to four weeks before,
  on the same day of the month before, and for the last day of a month on the last day of the month before. A daily job
  has to have started at that time on both days before. Culprit allows two hours more or less. Any other earlier time
  doesn't stop the incident, and the incident names it.

There is one incident for each statement for as long as it goes on. It is over after three complete hours in which the
statement was below the share or the 6 minutes. An hour that wasn't read says nothing. For the comparison, the collector
keeps the numbers of each hour for 11 days and those of each day for 35 days, without any statement text.

An incident that nobody fixes stays open. After 10 to 11 days, the hours from before it are gone, and so much work is the
statement's normal level. The incident says so then, with the time since when, and the findings no longer call it unusual.

If the statement needs that much again within 24 hours after the first quiet hour, nobody has fixed it. The same incident
goes on then, keeps its ID and its first time, and says how long the pause was. Later than that, it's a new incident that
names the earlier one. So a new nightly job opens one incident, which comes back once in the second night. From the third
night on, it's only a finding that calls it a daily pattern.

Aborted and failed runs of a statement in Query Store are judged by the same rules, with other numbers: at least 5 of them
in the hour, and at least 1% of the statement's own runs. So a statement that fails equally often all day opens nothing,
and one that has never failed opens one after three hours that Culprit read. A statement that needs much time and also
fails has two incidents, because the one can be over long before the other. Only the one about the failures reads how
the query was compiled. The collector follows an hour while it goes on. So if most failures were at its start and the
runs after them worked, the share can fall below 1% before the next read, and then nothing opens.

Query Store can have only a statement's hash in one hour and its text in the next. That's still one statement, with one
finding and one incident. If two statements can have the hash, nobody knows whose hour it was. Its finding says so, and
the hour counts for neither of them.

Hours are only compared if their query IDs mean the same queries, and an incident only goes on for as long as they do.
On Azure SQL Database, the database's own ID says that. On every other SQL Server, Culprit uses `database_guid` and
`recovery_fork_guid` from `sys.database_recovery_status`, which every login that can connect sees. Both stay as they are
when the server restarts and when the database is renamed, taken offline or attached again. After a restore, the
comparison starts again, because query 3 may be another one by then. The findings of each hour stay in any case.

An hour in which somebody cleared Query Store or switched it on has the usual borders, but only the runs since then.
The oldest interval that Query Store has can be such an hour. So Culprit takes its numbers as the least that ran: it's
no quiet hour, and it doesn't say what is normal. With the usual retention, the oldest interval is weeks old and is
never read.

The same goes for the last hour of a Query Store that has become read-only since, because it's full or because somebody
set it. It begins no new hour until it records again. On a readable secondary, read-only is normal and says nothing about
the hour. If Query Store is already recording again when Culprit reads the hour, Culprit can't tell that a part is
missing.

In an availability group, Culprit expects both IDs to be the same on every replica, so that an incident goes on after a
failover. If a failover starts a new recovery fork, the comparison starts again as after a restore. Neither has been
measured yet.

#### PostgreSQL, YugabyteDB, MySQL and MariaDB

These servers keep no hours, only counters that grow. Each read of them says what every statement did since the read
before, and Culprit adds up the reads of an hour. Then the same rules decide. The hours belong to one server. A standby
or a replica has its own, and an incident goes on when its server restarts. A server that doesn't say which one it is has
no hours. MariaDB says it in `server_uid`, which came with 10.5.26, 10.6.19, 10.11.9, 11.1.6, 11.2.5, 11.4.3, 11.5.2 and
11.6.1.

The first read after a restart has nothing that it can be compared with, so the time before it counts for no hour. Each
read says itself which server it's from, and Culprit compares that wherever it opens the read again: before it opens,
continues or ends an incident, before it archives one, and before it explains one. If another server answers at the same
address, its hours never continue the incident of the first one, also if its database has the same name. If a new
PostgreSQL cluster takes the place of the old one, the queries have new IDs, and the incidents of the old one end.

Each node of YugabyteDB counts only what ran on itself, so each one has its own hours too. If the address of a connection
leads to several servers, one statement can be heavy on more than one of them. It then has one incident, because it needs
only one correction. If that incident is over and another server still has so much of the statement, the next hour opens
one there. The report of each hour names the statement in any case.

On MySQL and MariaDB, these hours have limits:

- The server counts a run when it ends, and then all of its time at once. So an hour can have more time of a statement
  than it is long, and a statement that is still running is missing.
- The server has a limited number of places for statements. When they're all taken, it counts the calls of further ones
  without a name and without their time. Culprit doesn't rank the time in which such calls came, because it doesn't know
  how much is missing.
- A read has the statements of the sessions that had this database as their default one.
- The server doesn't record who sent a statement. Culprit leaves out those that read only the server's own tables.
- Of all waits, the server adds up only the time for locks for each statement.

#### ClickHouse

ClickHouse logs every statement that ends. The report on a database reads the last 15 minutes of that log. It also says
what each statement did in every full five minutes of them, and Culprit adds up these parts to hours. Two reports can have
the same part, and it counts once. Then the same rules decide, by the run time. The hours belong to one database on one
node, and two statements are the same one if only their values differ.

On ClickHouse, these hours have limits:

- A part counts from one minute after its end on, because the server writes its log every 7.5 seconds. If somebody has set
  `flush_interval_milliseconds` of the `query_log` to more than a minute, statements are missing in the hours.
- On a busy server a report can only read [the last 5 minutes or the last one](providers/clickhouse.md#limits-and-evidence).
  They rarely have a full part, so the hour isn't complete. The report says since when it has read the log.
- If more than 9 minutes are between two reports, there are parts that none of them has. The standard schedule has 5.
- A statement counts when it ends, and then with all of its time. One that is still running is missing.
- A report names 128 statements. It knows what all others did together, so the share of a statement is right in any case.
- Culprit adds up the run time and the processor time for these hours, but no waits.
- Failures don't count here, because each kind of failure in the log opens an incident of its own.

### An answer that gets better later

Query Store has an hour only when it is over, and by then an incident of that hour can be over too. When the collector has
read the hour, it looks there for the statements of the incidents that go on and of those that ended in the last 24 hours.
It asks the database nothing for that. If the hour names a query or a plan that the answer didn't have, or names it with
more certainty, the incident gets a new revision and a better answer. Its state, its times and its other facts stay as
they were. An hour that says nothing new changes nothing, and neither does a second read of it.

This works for SQL Server. The list of incidents that can still get better is on the collector's disk only. After a
recovery from the archive it is empty, so older incidents keep the answer they have.

### Sustained replication pressure

Culprit compares three consecutive scheduled replication captures from the same native owner. It opens one incident for the affected PostgreSQL slot or sender, MySQL or MariaDB channel, Group Replication member queue, or Galera member queue when both later measurements exceed the baseline by at least 64 MiB of WAL, 30 seconds of unconfigured channel lag, or 100 queued transactions, respectively. A plateau above that threshold keeps the incident active. Each comparison requires complete coverage, consistent roles and nonoverlapping capture windows at most an hour apart.

Incident history links to the original measurements. A complete reading at or below the original baseline on the same subject records recovery with its native time, value and receipt. Partial captures, changed upstreams, and intermediate values leave recovery uncertain. The incident worker reads the collector outbox and needs no additional database queries.

## Collector connection history

Scheduled baseline collection also retains **Culprit's own configured-connection attempts** in the
`collector-connections` family and `CulpritCollectorConnectionsV1` table. It observes the same bounded reader,
factory, setup and shutdown already used by that baseline. It adds no connection, ping, `SELECT 1`, retry, native
query or timer, and creates no new source schedule. Manual scans/probes and qualification experiments are not
included. Missing instrumentation, including an unhooked provider or file-reader path, stays unknown.

A focused investigation read or a file read is recorded here only when it fails, because the record carries the
failed read out of the outbox. So filter on `Purpose == "baseline"` before you compute a failure rate. The other
reads add failures without the successes beside them.

The subject is a configured connection: its saved name, configured engine, opaque connection ID and frozen route
revision. It is not a native database/member identity. These records are deliberately excluded from published
**database** discovery, native Health grading, SQL/plan analysis, running-counter comparisons and session actions.
A connection name is a configured label, not proof of a database, application owner or complete configured fleet.

The generated schema contains these fields in addition to the common publication/capture columns:

| Columns | Meaning |
|---|---|
| `ConnectionId`, `RouteRevision`, `ConnectionName`, common `Engine` | Exact configured metadata for this attempt, captured before its lazy factory opens |
| `Purpose` | What the attempt was for: `baseline`, `investigation` or `file-feed`. Only baseline reads are also recorded when they succeed |
| `OriginalAttempt`, `OriginalState`, `OriginalStatus`, `OriginalStop` | Original allocated capture/optional terminal-manifest receipt, Outbox state, complete/incomplete manifest status and optional typed stop; absent terminal status stays null |
| `CollectorOutcome` | The original API returned a manifest, failed with a typed code, or was not retained; `returned` can still accompany an incomplete manifest |
| `ConnectionOutcome` | `success`, `failure` or `unknown` for the recorded collector connection work; it is not a database-up/down verdict |
| `SourceWork` | Last retained native-work settlement for that original attempt: `not-started`, `active`, `quiescent` or `unconfirmed`; an interrupted active owner remains uncertain |
| `OriginalEvidence` | Whether a terminal original was retained, was positively empty before native identity/evidence, or may contain native evidence; missing proof is explicit |
| `CollectorStartedAt`, `CollectorFinishedAt`, `CollectorElapsedMs`, `OrderedCollectorClocks` | Collector UTC bounds, optional original monotonic API duration and explicit wall-clock ordering |
| `ConnectionPhases` | Optional bounded original attempts/phases, connection use, reader generation, typed outcomes/codes, client clocks and monotonic phase durations |
| `OriginalSourceQueries` | Original source query count when its terminal manifest exists; the separate local control output itself issues zero source queries |
| `NativeTargetLink` | Optional opaque target/source pointers from the same validated original description; no role, member, session or permission capability |
| `Details` | The whole typed collector control record used by the shared verified decoder |

Use the fields together. A credential-preparation error before a reader exists can retain a failed
`CollectorOutcome` with unknown `ConnectionOutcome` and no phase ledger. A later permission/query failure can
leave an earlier successful connection fact while the manifest remains incomplete. Native codes are retained
only where the original recorder supplied them. Missing/omitted phases, cancellation or unconfirmed work never
become a successful zero-duration connection. There is no inference from error wording.

These clocks describe collector work, not native sample time, outage onset or publication latency.
`CollectorElapsedMs` is the original API lifetime, not a new ping measurement. Phase durations may overlap and
must not be summed into end-to-end latency. After interruption, an unavailable duration stays null; subtracting
UTC labels does not repair it. `CollectedFrom`/`CollectedUntil` are the later local control-output capture clocks,
so replay/backfill or delayed delivery must not be treated as a new outage.

Only configured name/engine/opaque routing identity and bounded typed evidence are exported. Passwords, tokens,
source credential references, endpoint metadata, error text/hints and SQL payloads are not in this family. Reading
it uses the existing independent warehouse-query and recovery profiles, never source database credentials or a
live-provider fallback. Warehouse access can still fail even if a connection-control record reports success.

The original attempt is pinned until its local canonical control is Ready. That snapshot and its output
allocation survive restart without regenerating the attempt's clocks or body. Missing terminal manifests retain
an unknown original-proof state.

A failed read frees its outbox slot when three things are true: its record is archived, its database work is
settled and no investigation refers to it. Whatever the read wrote before it failed is archived with the record, in
the `partial` part of the range manifest. These files are kept for inspection and are never read as evidence. A read
whose database work is unconfirmed keeps its slot until its end is confirmed.

SQL Server recognizes the edition check and the statements it uses to establish database identity.
Azure SQL may deny the identity read or return no visible row for the current database. The collector
records a missing row separately from an explicit denial. Neither is evidence of an idle database.
`OriginalEvidence` says that a read is empty only when its sealed receipt matches a known sequence of checks with no
native session measurement and no saved rows.

Both deployment generators include the table, mapping and the same publication/membership-checked `Eligible`
and `Rows` helpers used by other analytical families. This append-only control family has no native `Current`
view. Regenerate the schema assets for the selected contract before delivery; normal startup does not apply DDL.
Do not query an unpublished landing table as if it were complete evidence.

For an advanced individual-capture read, use the existing exact committed range from that collector's delivery
metadata and the [read-only evidence configuration](#components-and-ownership):

```sh
culprit collect evidence read --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --family collector-connections --json
```

The same bounded `EvidenceReader`/`EvidenceService` path checks publication, the exact recovery namespace,
manifest, projection indexes, row membership/digests and EOF. Complete retrieval confirms this selected control
record, not native health or continuous availability. Missing publication, rows or proof retain read gaps.
There is currently no configured-connection-name/time browser, MCP tool or friendly alert wrapper for this family;
the database resource/incident picker intentionally cannot substitute for that missing connection-control view.

## Components and ownership

[Collector](../crates/culprit-collector) runs the capture and publication workflow.
[Collector Host](../crates/culprit-workspace/collector-host) owns the local journals and recovery files.
[Evidence](../crates/culprit-evidence) defines the durable records and verification contracts.
[Warehouse](../crates/culprit-warehouse) reads published data and verifies selected originals.
[Workspace](../crates/culprit-workspace) supplies installed providers, readers and writers.
The [store registry](../crates/culprit-workspace/store-registry) binds each configured adapter
to the capabilities enabled for the host.

| Component | Responsibility |
|---|---|
| Engine knowledge | Declares the read, its SQL, typed rows, units and evidence rules |
| Provider native reader | Acquires the declared rows and owns paging, native scope, cancellation and settlement |
| `CaptureSource` / `SourceFactory` | Describe and read one bounded native observation; settle cancellation |
| `FleetBackend` / `FleetRunner` | Source authentication, static assignments, due work, backfill and coverage gaps |
| `Outbox` | Exclusive local ownership, capture revisions, private files, quota and diagnostic working sets |
| Shared diagnostic worker | Analyze sealed native inputs, retain episode lifecycle and analysis status, and commit separate diagnostic captures |
| Injected pure synthesizer | Reuse the analysis pipeline and original evidence interpreters to produce warehouse diagnoses |
| Durable synthesis queue | Retain pending inputs, bounded context selection, output identity and analysis failure status |
| `RecoveryStore` | Immutable native objects, fenced commits, historical coverage and unfinished delivery index |
| `TelemetrySink` | Destination dispatch, exact value/membership readback and completion publication |
| `DeliveryWorker` | Independent native archive and analytical loops, with separate durable progress journals |
| `CollectorService` | Stop admission and await both source and delivery owners during shutdown |
| Native host composition | Installs providers, credentials and adapters and supplies native interpretation to the service contracts |

Additional sources implement the existing provider/telemetry contracts. Additional recovery or analytical adapters
implement their respective interfaces. The source's owner declares the read and its typed evidence, and the provider
acquires it. The host installs the adapter's Evidence read registration for archive reads and enables `write` only
for a configured publisher. Desktop archive connections use the read-only Warehouse service. The
[native service graph](ARCHITECTURE.md#native-service-graph) describes these composition boundaries.

Embedders can read a specifically selected committed capture through
`culprit_evidence::analytical::evidence::EvidenceReader`; the store crates expose `evidence::AdxReadStore` and
`evidence::ClickHouseReadStore`. The reader accepts an authenticated `CommittedRange`, selected evidence families and a read budget.
`EvidenceFamily::ALL` declares the supported families: resource samples, native cumulative wait-counter samples, native activity observations, inline typed operational facts, object, query and
plan definitions, interval query runtime and query waits, derived diagnosis outputs, and collector connection controls. Runtime and waits retain native identities, dimensions,
outcomes, exact execution counters, units and query/plan references. Definitions retain native context and plan-to-query
parents. A complete preview or a verified compressed definition can reconstruct an available SQL or plan body.
A recovery-only reference requires access to the recovery store. A native unavailable payload keeps its original reason.

The archive retains a separate receipt for every interval. Within one source scope and redaction version,
it can store identical complete plan text once. The writer groups compressed bodies into immutable objects
and saves their addresses with the rows. Truncated and unavailable plans stay in their original rows.
The reader follows the addresses and verifies the reconstructed bytes against the original batch.
It needs no access to the source database or to the writer's lookup directory. A missing or corrupt object
prevents verification of the affected intervals. Before reusing plan text the writer checks the stored bytes
against the fresh capture. If the stored object is missing or damaged, the new interval gets a separate
verified copy. Older references remain unchanged. After a successful bounded read, the writer can rebuild
a malformed lookup directory from new captures. It replaces the directory only if its version still matches.
An archive that cannot be reached is retried.
Never expire individual plan objects by age. A newer interval may still reference them.


Resource samples retain the native data-I/O accounting basis separately from the percentage, scope and limit.
Hyperscale local SSD accounting includes RBPEX and tempdb and excludes page-server I/O; unknown pool accounting
cannot borrow a member database's profile. Read native waits with `--family wait-counter-samples`: original wait
names, exact counters, reset evidence and typed log-governance reasons remain historical facts, without naming a
current limiting component or request.
Scope, reset evidence, source coverage and observation bounds remain attached to the typed records. The reader does
not select a latest head, resolve references across captures, merge epochs or create a report.
`is_read_complete()` confirms retrieval of the selected capture's evidence. Native source coverage remains
independent: a fully retrieved capture can still contain partial or unavailable native sources.

Acquisition integrity and statement-reference resolution are separate. A sealed, rechecked capture may contain
original runtime/wait rows whose query or plan definition could not be resolved. They retain no semantic `RecordId`;
physical receipts bind their exact batch, one-based ordinal and original payload digest. Such captures can finish,
advance collection and retire normally after verified delivery. Every supplied definition ID still has to resolve,
and incomplete source reads or unconfirmed shutdown cannot take this route. Informational readback preserves these
facts and uncertainty without granting trusted query totals or diagnostic escalation.

An explicitly configured MCP host can also read original local captures through `LocalCaptureReader` and the
engine's optional `OutboxCaptureReader` adapter. `culprit mcp --evidence-outbox DIRECTORY` installs that capability;
`analyze_capture` accepts a delegated connection, its exact original observation ID and the closed analysis choice
`page_server_reads`, `memory_clerks`, `hyperscale_log_components`, `performance_counters`, `database_properties`,
`instance_resources`, `numa_nodes`, `compilation`, `configured_log_rates`, `connection_outcomes`, `jobs`, `request_memory`, `task_space`,
`current_request_work`, `statement_work`, `maintenance_progress`, `completed_spills`, `storage`, `blocking` or `session_census`. The existing
Outbox owner checks the journal association, Ready state, confirmed native shutdown, manifest and every artifact
in one canonical verification pass before projecting the requested analysis. Page-server reads keep runtime rows
and independently matched query definitions. Memory clerks retain all original Operational rows and source
coverage, including unrelated sources, in a captured raw carrier. Their shared-instance scope and native read
bounds establish no correlation to the current database scan or any query.
The other Operational reports use the same original owner and family-specific pure evidence rules. A missing
declared family is refused; an unavailable native source retains its unavailable state despite a complete local
file read. Query-global compilation context remains separate from physical acquisition ownership. Details return
at most five entries with separate original and presented counts. Optional SQL companions are not opened implicitly.
Grant and task reports include exact native measurements and generation-checked request context. A current
statement is not the statement that acquired a reservation or allocated temporary pages; unresolved and changed
relationships withhold its SQL. Focused work keeps the original participant's client labels and clock separate from
the later native point. SQL previews are bounded and redacted. Database-reported client names do not establish a
business-service or source-code owner.
It performs no native, recovery or warehouse read. The original native window, optional population membership,
collector clocks and actual local verification bytes remain distinct in the result.

Blocking analysis consumes the selected focused Activity closure and its exact original Activity capture under
one worker and cumulative row, byte and absolute deadline allowance. Each input passes the same canonical
journal/manifest/body verifier once. The parent comes only from the authenticated focused receipt, never a latest
lookup. Missing, changed or unsettled parents fail the analysis; native source gaps and unverified original scope
remain explicit after a complete local read. Presented chains, nodes and relationships are bounded independently
of original counts, with no live administrative action attached to historical identities.

`culprit scan CONNECTION --evidence-outbox DIRECTORY --memory-clerks-capture OBSERVATION` explicitly attaches
one verified clerk capture to the normal report after confirmed native scan shutdown. Existing captured or live
clerk input is refused rather than overwritten. Both original capture association and raw rows survive saved-report
reanalysis; ordinary scans neither discover an outbox nor acquire clerks.

`culprit scan CONNECTION --evidence-outbox DIRECTORY --hyperscale-log-components-capture OBSERVATION` attaches
one verified component capture through that same reader and scan owner. Choose exactly one capture attachment.
The original database incarnation must positively match the scan; the original member, clocks, rows and receipts
remain unchanged. Saved and shared reports replay the evidence without retaining an outbox connection.

Selected-database properties use the existing database-settings catalog read during a scan. Selected database
Operational captures retain the same finite point in their first-clock dispatch; other clock and authority reads
remain independent. `culprit collect evidence analyze --config FILE --range SHA256 --analysis database-properties`
replays that original Operational evidence without reconnecting to the source. Health folds the same shared
interpretation under **Selected database properties**. Native codes, descriptions, connected updateability,
catalog read-only flag and unknown fields remain separate. Query Store enablement is not its actual capture mode;
no property alone establishes a problem or authorizes a configuration change.

Recorded diagnostic history is a separate read-only workflow. Use
`culprit collect evidence analyze --config FILE --range SHA256 --analysis incident-history`
to interpret the selected authenticated `OperationalSamples` revisions. The optional local MCP capability accepts
`analyze_capture` with `analysis: "incident_history"` and the original observation ID. Both use the existing
capture verifier and retain revisions in every state, including work that has retired from the
controller checkpoint. Missing selected bodies remain partial; a reference does not establish that its payload
is still available.

Health also offers **Open diagnostic JSONL…** for an explicitly chosen `OperationalSamples` JSONL file listed
in a diagnostic capture's manifest. This is a local, source-free import with structural validation only; the
manifest, source and completeness of the historical selection are unverified. It does not load collector,
warehouse or recovery runtime adapters into the desktop. The file reader limits the artifact to 8 MiB,
each line to 256 KiB and the input to 4,096 records; the report accepts at most 256 distinct revisions and
pages ten at a time. Its five-second operation cutoff includes queued file work; a started file worker retains
its existing blocking-pool permit until it returns. No database is contacted.

Every history surface preserves original observation and collector-analysis times separately. Recorded
follow-up admissions, attempts and native settlement are past facts, not permission for current session actions.
Only the chosen revisions are shown: unselected or later revisions may change the lifecycle or analysis, and
source-observation groups are not unique event/execution counts. Imported history stays separate from current
Health grades and database actions; it is never used to restore controller state.

`CompletedCaptureBudget` applies to both local snapshot and query-history reads: 10,000 retained rows, 8 MiB of
all verified artifact/manifest bytes and five seconds by default, including queueing. Limits refuse rather than
truncate; unselected artifact bytes still count. Cancellation joins any started worker before releasing ownership.
The MCP response presents at most five entries, with matched redacted SQL previews capped at 512 characters and
the complete compact JSON capped at 64 KiB. An active external owner is refused; an embedding host can inject its
existing `OutboxDelivery` instead. Local native-reference positions start at zero; analytical storage ordinals
start at one, with conversion confined to the shared adapter.

Reads need warehouse query access, without an ingestion identity, plus the independently configured recovery
identity for the committed manifest and immutable projection indexes. Reopening the manifest and checking those indexes does not reread every native
payload. Keep validation indexes for as long as these warehouse investigations are required. Missing publication,
rows or proof indexes remain explicit gaps. The reader rejects conflicting content. Where the warehouse has only
an incomplete 1 KiB SQL or plan preview, a reduced fact detail or reduced native precision, the reader reports a
recovery gap by default. It downloads native payload bodies only when `EvidenceReadBudget.recovery_payloads` is set and
the matching recovery store is supplied. That opt-in can reconstruct only verified preview and native-representation
gaps. It cannot repair missing warehouse rows, publication or proof indexes, nor replace unavailable native data.

`RecoveryPayloadBudget` limits the complete read to 8 native objects and 64 MiB by default; accepted limits are
1–128 objects and 1 byte–256 MiB. Each admitted object is a complete native batch, so its whole byte length counts even
when only one row needs reconstruction. All required batches must fit before any payload body is opened; otherwise
the read fails with a capacity error. Payload bytes, EOF, native row identities and original receipts are verified before reconstructed records
are returned. Recovery objects and bytes are reported alongside warehouse queries, responses and proof bytes.
An answer reads the archive's root, `recovery.json`, once, however many captures it opens. The root grows with the
databases and with what waits in the archive, and not with the question. So it isn't part of the proof bytes, and an
answer reads as much of it as a collector may write, 8 MiB. `archive_work.root` says when it was read and how large it
was. A capture that the archive got after that can be missing in the answer. If the answer needs one, it reads the root
again.
The existing caller deadline and cancellation own these read-only bodies; no source connection or archive writer
is opened.

With Workspace's `collector` feature, `culprit_workspace::collected_evidence::analyze(&capture, population)` feeds one
verified query-history capture through the existing pure checks. `None` returns independent analyses for every
source-declared execution group; `Some(&NativeIdentity)` selects one exact captured group. It returns
`CollectedQueryAnalysis`: one original authenticated evidence `context`, the `requested_population`, and separate
`analyses` containing their own population, query inputs, workload, findings, assessments and limitations. Their
runtime totals are never pooled. Unknown execution-group coverage stays unknown, with no comparable workload or
denominator; it does not become an unpartitioned history. The captured source catalog distinguishes positively
unpartitioned history from known groups. Analysis does not open a database or manufacture a current server snapshot.

The SDK's retained-analysis limit is 256 MiB of compact JSON for the complete output, including the single original
evidence context and every independent result. It measures serialized size without allocating that JSON output and
rejects an oversized analysis with a capacity error, returning no partial analysis. Select one execution group or
read a smaller capture to stay within the limit. This ceiling is separate from the caller's archive read budget and
the CLI's `--max-output-bytes` output limit; increasing the CLI limit does not raise the SDK ceiling.

Sources can declare a plan-independent native cohort for comparable runtime fragments. Analysis
groups only the same exact query reference and declared cohort within one source interval; native execution
outcomes, replica identities, contexts and generations remain separate. Without that declaration, exact plan
references and all native qualifiers remain part of the grouping. Shared code never removes provider qualifiers
to infer comparability. Every input measurement retains its original identity and references.

Plans within a declared cohort retain execution-weighted costs and their own bounds. Missing extrema, CPU or
compiled context remain unknown; fragment standard deviations are not pooled without sufficient statistics.
Recorded variation can justify investigating inputs, estimates, waits and resource demand. It does not prove
parameter sniffing, current plan use, overlapping plan lifetimes or a safe plan to force. Unobserved forcing status
is unknown rather than false. Waits join only the exact plan population with positive runtime in that cohort.
Missing runtime rows withhold the workload denominator. Within each selected execution group, unresolved original
runtime query/plan references also withhold its denominator; another group's unresolved references do not erase
that group's independently qualified totals. Native counters
remain available in the original context and focused explanations. When the original references closed but some
definition bodies were not retrieved, known runtime stays in the conservative denominator rather than overstating
the share of the remaining statements. Unsupported metrics remain in the native context. Proven monitoring and
engine-internal statements are excluded from application totals and recommendations.

Sources can declare a bounded native wait vocabulary in the authenticated capture description. Both warehouses
preserve the same declaration; the analysis consumer never chooses a dictionary by engine or source name. Known
categories contribute observed totals, while unknown categories and inexact values remain explicit limitations.
Workers, CPU, compilation and memory waits are distinct classes. Native category IDs and names remain in
the retained context; a category does not identify an individual native wait type or a blocking query.

The current capture setting and historical interval qualification are independent facts. Query Store's current
`ON` setting does not prove that waits were collected throughout an earlier interval, and `OFF` does not erase
retained positive waits. The SQL Server adapter reports historical wait coverage as unverified. A zero for an absent
wait class requires independently qualified interval coverage, a complete selected wait family, exact query/plan
joins and a declaration that the source measures that class. Partial captures can still support positive findings.
Aggregate waits do not identify which executions were slow or rule out parameter-sensitive behavior.

This consumer does not combine captures, estimate database health from absent measurements or expose a warehouse
connection in the desktop app. Missing current metadata, schema and settings prevent executable fix SQL in both
findings and nested plan insights, after the normal analysis pipeline has annotated the plans. The explanation,
verification and original native evidence remain available. Analysis provenance identifies archived telemetry explicitly.

`EvidenceReadBudget` bounds rows, queries, proof bytes and caller wait. Its per-response and total byte limits cover
complete native query response bodies, including metadata and completion frames; HTTP headers, TLS and
authentication traffic are outside those byte budgets. Each request is also limited by the remaining body budget;
decoded row encodings respect the per-response ceiling, and proof objects have a separate ceiling.
Caller timeout ends the caller's wait; it does not acknowledge that a
warehouse query has stopped.

### PostgreSQL replication errors

Two scheduled operational captures can establish new subscription apply errors, initial table synchronization errors, or standby recovery conflicts. The incident identifies the subscription or standby database, the native reason when available, and the exact count between the two source reads. PostgreSQL 18 subscription conflict counters can provide further detail about that interval, including an insert that encountered an existing unique key. Both original readings are retained with the incident.

A comparison requires the same physical server, process start, database, role, and statistics reset. The subscription OID must also match for subscription errors. A restricted reader can still collect the totals when PostgreSQL withholds the server identity. An unchanged total provides no evidence that replication resumed. These investigations use the scheduled operational queries and can be read back from the archive.

A subscription stops at a row that it can't write because the same key is there already. PostgreSQL counts these rows
from release 18 on. Such a row comes from a transaction that has ended, because the subscription waits for one that is
still open. PostgreSQL doesn't keep whose it was, and the incident says so first. If that number rose together with the
errors, the incident also asks once who else writes to the subscription's tables: other subscriptions that fill them, and
sessions with a transaction that writes there and was open already when the errors were counted. That transaction isn't the
one with the row, but an earlier one of the same application can be. Each session is named with its login, application,
host and statement. A single session is only called likely. If there are several candidates, the incident names all of
them and says that nothing shows which one it was. The server log names the table and the key, also on PostgreSQL 15 to
17. To see other logins' sessions, the collector's login needs `pg_read_all_stats`.

### InnoDB redo and free-page waits

Two complete operational captures can show how often InnoDB waited for redo-log buffer space or for a clean buffer-pool page. The incident cites both native readings and the interval on the reporting MySQL or MariaDB instance. Write rate, flush activity and storage latency help explain the waits. The counters alone measure neither elapsed wait time nor an individual database’s contribution.

The collector reads the two named metrics in its existing `INFORMATION_SCHEMA.INNODB_METRICS` query. An interval requires matching native server identity, metric, enable time and reset time. A disabled instrument, missing reading, changed server or decrease in the counter interrupts comparison. The collector leaves server instrumentation settings under the operator’s control.

Whoever changes many rows fills both. Once the statement counters of this database cover the time of the waits, up to five minutes later, the incident names the statement that changed the most rows in that time, with its share of all changed rows. It says that the statement had a part in it, never that it made InnoDB wait. Statements of other databases on the server aren't in these counters. The server counts a statement when it ends, so one that is still running isn't named.

### Investigate a committed capture

`collect evidence` opens only the selected warehouse and recovery profiles. It neither opens a source database nor
initializes a namespace, acquires collection ownership, changes checkpoints or submits ingestion. The configuration
has no source inventory, workspace, delivery or staging fields. For example, `archive.json` can use ClickHouse query
access and an independent S3 proof reader:

```json
{
  "pipeline": "pilot",
  "shard": "shard-0",
  "credentials": {
    "warehouse-read": {"kind": "password-environment", "username": "culprit_reader", "variable": "CULPRIT_WAREHOUSE_PASSWORD"},
    "recovery-read": {"kind": "aws", "profile": "culprit-archive-reader"}
  },
  "recovery": {
    "provider": "s3",
    "options": {"bucket": "culprit-private-recovery", "region": "eu-west-1", "prefix": "pilot/shard-0", "expected_owner": "123456789012"},
    "credential": "recovery-read"
  },
  "warehouse": {
    "provider": "clickhouse",
    "options": {"endpoint": "https://warehouse.example:8443", "database": "culprit"},
    "credential": "warehouse-read"
  }
}
```

The pipeline, shard, destination and recovery prefix must identify the original committed namespace. Set
`CULPRIT_CAPTURE_RANGE` to its exact range ID, then select the required families or an analysis:

```sh
culprit collect evidence read --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --family operational-samples --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis queries --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis queries --workload-population "$CULPRIT_EXECUTION_GROUP" --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis native-failures
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis jobs --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis connection-outcomes --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis request-memory --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis session-memory --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis page-waits --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis statement-work --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis task-space --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis runtime-distributions --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis compilation --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis compilation --definitions-range "$CULPRIT_DEFINITIONS_RANGE" --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis completed-spills --definitions-range "$CULPRIT_DEFINITIONS_RANGE" --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis maintenance --with-recovery-payloads --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis cleanup --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis cached-plans --json
culprit collect evidence read --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --family tuning-observations --json
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis tuning --json
```

`memory-failures` selects the retained SQL Server OOM analysis; `native-failures` selects native structured
diagnostics. Both call the scan's existing pure explanation functions, reference original native rows once, and
retain source qualifications separately from warehouse read gaps. Query analysis requests its four definition,
runtime and wait families. No mode invents current server metadata or query ownership.

Query analysis shows separate execution-group sections by default. Its JSON retains the native choices at
`context.source.observation.data.population_catalog`, with all original rows and proof context once. Set
`CULPRIT_EXECUTION_GROUP` to an exact ID from that captured catalog to select one group with
`--workload-population`. The option applies only to query analysis. An absent ID is rejected; if several captured
identities share that ID with different qualifiers, use the SDK with the full native identity. Neither native labels,
role history nor the connected compute member selects a group. Selection happens after the same verified
whole-capture archive read, without another source read or a change to recovery-payload opt-in and proof checks.

`request-memory` explains native execution reservations from a database-target `current-request-memory` capture.
Waiting requests are affected participants; granted and used amounts are separate measurements. A matching current
statement or native resource ID does not establish which statement acquired a reservation or caused another wait.
Unassigned observations remain unassigned rather than becoming the selected database's demand.
The same bounded read retains native queue position and other generation-checked reservations on the same resource.
Those entries describe the observed database subset; they do not establish available pool capacity, complete queue
membership or which reservation caused a wait. Native queue positions from different queues are not comparable.

`session-memory` explains tracked allocations from a shared-instance `session-memory` capture. Current allocations,
controlled allocations and session high-water marks remain distinct, with exact integer byte values. A separately
observed event, digest or database label is context, not the allocating statement or database ownership. Neither
mode sums unrelated amounts, derives a rate from one observation, constructs a synthetic database snapshot or
reconnects to the monitored server. Their report entries reference the original native facts by key and identity.

`page-waits` explains database or explicitly assigned shared-resource `page-wait-targets` captures, including
focused captures, through the scan's pure view. It distinguishes
memory-page contention from page I/O and references the original request and wait resource. Page mapping and
request rechecks are independent: checked current page metadata can remain after an original wait or request ends.
Before/after clocks distinguish a matching statement, a changed request and a wait that is no longer observed.
SQL Server can show a request as `AWAITING COMMAND`, without an active statement, while it still waits for a page.
Its wait is followed up like any other. The rechecks compare its login, request and start time, and it stays the
same request only while it still has no statement. The report says that there is no SQL to show. When SQL Server
named no session as the holder, the report says that too and offers no current session instead.
Most waits for a page in memory are over within milliseconds, before the question about them arrives. The question then
reads the page once and says which table or index it belongs to, and how long after the poll it was read. During the wait
it can still have belonged to another table, so this makes nobody responsible, and after two minutes the page isn't read
any more. In tempdb, pages change hands so quickly that only a system table counts. The question does the same for a
request that waits for a page of tempdb while it works in another database, also if only one of its parallel tasks waits.
If the poll was one of the whole server, the page can be in any database. The question then reads its header from the
database that Culprit is connected to, and gives the number of the table and the database instead of a name.
When one task of a parallel request waits, another question asks who holds the page. It compares the wait of the task, so
it needs no table. That is why it's also asked after the poll of a whole server, for a page of tempdb, and before SQL
Server 2019, which doesn't say what a page belongs to. Who writes to the page can only be asked in its own database. After
the poll of a whole server nobody asks that, and the answer says why. To learn it, and the name of the table,
poll that database itself, on SQL Server 2019 or later.
None of the questions about pages, and also not the list of who uses tempdb, keeps anything in tempdb itself. They answer
also when tempdb is full or when everybody waits for its pages. Only the names of indexes and the load of an Azure SQL
database still take a sort of a few rows.
The question also names up to 12 more sessions that waited for the same page in that poll, one for each statement. Once
the page is stored, one last statement reads from the plan cache what all of them ran, and the incident says which
procedures the wait hit most often. That makes them affected, not responsible. If this statement is refused or too late,
only the texts are missing. It is sent a second time only when somebody was changing one of the procedures at that
moment, and leaves that one out. Texts that an incident of the same database read within the last minute aren't asked
for again.
Statement links require matching statement checks and trusted source context; plan links require matching native
plans too. Unresolved context outside the database remains unowned. Equal page metadata does not establish
continuous physical identity, a latch holder or an exact causal share. Parallel workers keep separate capture-local
task references, native waits and raw blocking fields while retaining their coordinator's independent context.
An unverified task population leaves coordinator rows useful and marks coverage partial. A focused activity
follow-up has no original task identity and therefore cannot substitute a parallel worker for its coordinator.
Verified SQL Server headers distinguish PFS, GAM, SGAM and IAM maps from heap and index pages. Their next steps
address the observed allocation mechanism; page-I/O waits retain storage guidance. These classes do not establish
which writer caused contention or qualify an application-database reader to inspect shared tempdb.

For a focused page capture or paired native task capture, supply its declared original Activity range:

```sh
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis page-waits --activity-range "$CULPRIT_ACTIVITY_RANGE" --json
```

Both captures share one cumulative read budget and deadline. The original capture, manifest, source scope, member,
role and native generations must match the declared parent. A focused capture retains its original wait and
historical blocking-session context; all matching requests on a reported blocking session remain separate.

A paired task capture can retain earlier statement and client context only for the exact request and initial
statement token in a complete authenticated original frame. That context keeps its earlier observation time;
the later task keeps its own wait, resource and counters. Earlier blockers or wait resources never transfer to the
task. Negative session-generation evidence withdraws the affected earlier context while retaining task facts.
Missing or incomplete original bodies remain unavailable, and later SQL cannot replace them. This context does
not establish the current statement, latch acquisition, a current holder or the query that wrote the page.

`page-wait-writers` analyzes a separately captured investigation of at most eight original requests. The native
reader rechecks the waiter, mapped target and request generations, then binds selected write operators to the
original object or index. A planned write makes that statement a candidate contributor; it does not establish
physical-page access or latch ownership. Read-only and unrelated plans remain distinct. Changed or missing
requests never inherit another request's SQL. This profile adds no ordinary scan queries. The collector asks it by
itself, within the row and time limits of Culprit's built-in safety policy, once it has authenticated the original
Activity and page receipts. Preview-only bodies stay unavailable until explicit bounded recovery hydration.

```sh
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis page-wait-writers --with-recovery-payloads --json
```

`page-task-holders` explains a separately captured SQL Server task-holder investigation through the same SDK:

```sh
culprit collect evidence analyze --config archive.json --range "$CULPRIT_HOLDER_RANGE" \
  --analysis page-task-holders --json
```

The first and final native task/request points keep their own timestamps, generations and SQL availability. A final
page-mapping check keeps its own timestamp and remains separate from the original mapping and both holder points.
SQL Server can append latch diagnostics to its `database:file:page` resource text. The shared native parser extracts
the page coordinates while retaining the complete original text. Changing diagnostic flags does not change the
physical page; a `Task` value inside that text does not establish a resource owner.
Matching endpoints do not establish continuous ownership, latch acquisition or the statement that wrote the page.
Task addresses alone do not identify a request generation. Text limits displayed entries and SQL excerpts; JSON
retains the typed report and original archive context within `--max-output-bytes`. Missing native or warehouse
evidence stays unavailable. Incomplete SQL previews require the same explicit, bounded `--with-recovery-payloads`
option; recovery cannot replace missing warehouse rows. This command opens no source database.

The SDK's `PageWaitTasks` selection binds a page-task population to an exact earlier Activity capture before native
work starts. The immutable request and manifest retain that association; outbox and recovery retain both original
receipts. A follow-up answers only that task's point question and does not resolve its coordinator's incident.
Ordinary unpaired page captures remain raw evidence.

The collector asks about the tasks by itself when the first activity poll that saw a long-running request shows it
waiting for its own workers: a wait of the kinds `CXPACKET`, `CXCONSUMER`, `CXSYNC_PORT` and the like. It asks before
the general question about that request, because a page wait is over in moments, and the general question follows in any
case. When a task waits for a page, that wait becomes an incident of its own, and the question about who holds the page
is planned as soon as the answer about the tasks is analyzed. A request that begins to wait for its workers only after
that first poll gets the general question alone. That doesn't mean that it ran without workers.

Sibling incidents from that frame share one population stage; later baselines do not replace its original context. The
stage gets one chance: if the read fails, it isn't repeated for that poll, because by then the tasks wait for something
else. Admission still requires the exact route, the original native member, process and role, a safety or cost approval
and the caller's budgets. The complete eligible original request roster is authenticated before
reservation. Current rows must match its database, native session/request generations and statement tokens before
using page-enrichment slots or reading page headers, SQL and index context. New or recycled requests are excluded;
a roster exceeding the existing request-size limit is refused without trimming it. Both reads run under Culprit's
built-in safety policy, which fixes their statements and their row and time limits. Nobody has measured what they cost
on a production server. Missing task rows leave the original incident as it was; they do not establish recovery.

To see tasks, a login needs `VIEW SERVER STATE`, from SQL Server 2022 on `VIEW SERVER PERFORMANCE STATE`, and on Azure
SQL Database `VIEW DATABASE STATE`. In an elastic pool and on Basic, S0 and S1, Azure shows them only to the
`##MS_ServerStateReader##` role. The question is asked without that right too, because only the server knows what it
shows. The tasks that it shows count, and the answer says that there can be others. To see what a page belongs to, a
login needs the same right on SQL Server. Microsoft's page names a right on the database for it, but SQL Server 2019
and 2022 refuse that one. For Azure SQL, Culprit names `VIEW DATABASE STATE`, as Microsoft's page does. If the server
shows no tasks, the long-running request still gets its general answer, and its history names the missing right.
Without the second right, the wait of the task is still recorded as an incident that names the missing right. In both
cases every other question and incident goes on.

The answer about the holder names the request that held the page, its login, application and host, its statement, and
how long the task had waited by then. SQL Server doesn't tell since when a request holds a page. The answer is also one
point in time, so it doesn't prove that this request caused the whole wait.
After a poll of a whole server, the request can work in any of its databases, and the connection has the catalog of
only one. The server names who holds a page all the same. The answer then says what the page belonged to when Culprit
read it once, and doesn't compare that at both looks.

The SQL Server shared-tempdb reader separately verifies the native instance, process, tempdb and selected files.
The affected request keeps its application database; the mapped page keeps its shared-resource owner. Scans reuse
that reader when both page-target and shared-resource collection are selected. One population supplies at most eight
targeted page addresses, within the existing read envelope. Shared source names remain private to authenticated
recovery metadata; warehouse facts retain opaque owner references. Automatic escalation from a database episode
requires its authenticated original participant, a separately captured shared owner and production-cost qualification.
The captured waiter population remains partial; an empty result cannot establish that the whole instance had no
tempdb contention.

SQL Server shows no GUID and no creation LSN for tempdb's first data file. Nobody can remove that file while the server
runs, and tempdb is created again at each start. So on SQL Server 2019 and later, which say what a page belongs to, every
page in it is identified by the running server instead, also one of a table. The reader verifies the same native member, process, connection and tempdb
generation, and that the file is an online data file through the final check. It leaves the missing GUID and LSN empty.
Whether the page still belongs to the same table is compared at both looks, as in every other file. All other files,
those of an application's database and the further ones of tempdb, still need their GUID. This says neither that the page
belonged to the same table in between nor who holds the latch or why. Managed variants and production overhead need
separate qualification. See Microsoft's [primary-file rules](https://learn.microsoft.com/en-us/sql/relational-databases/system-catalog-views/sys-master-files-transact-sql?view=sql-server-ver17),
[file removal restriction](https://learn.microsoft.com/en-us/sql/relational-databases/databases/database-properties-files-page?view=sql-server-ver17)
and [tempdb lifecycle](https://learn.microsoft.com/en-us/sql/relational-databases/databases/tempdb-database?view=sql-server-ver17).

`cached-plans` analyzes `cached-definitions` or `retained-plans` captures from `object-definitions`. It reuses the native
plan parsers and existing plan insights. SQL Server statement selection requires one matching native hash, or one
unambiguous statement when the hash is unavailable. Original module metadata can establish a cached or retained TVP input;
another capture's module header cannot supply missing historical metadata. Estimated rows, actual rows and cache
execution counters remain separate. Yugabyte node-cache counters retain node scope and use the Yugabyte parser.
On SQL Server a `cached-definitions` capture begins with the statements that used the most CPU and reads sixteen at a time. If
its time, its budget or the load of the server ends it early, it keeps what it has and says how many of how many that is.
Stored SQL Server plans mask database names, so named relations in JOINs remain unclassified without retained proof
of their original bindings. Direct and all-variable module proofs remain available. A TVP classification does not
suppress an independent native Cartesian-join warning.
When supported, the same bounded payload read also retains current table-type columns, native byte lengths,
collations and index keys. This catalog context has its own collection clock and current object/type identifiers;
it is separate from the original parameter declaration and does not establish the schema used at compilation.
Missing visibility, changed associations and collection limits remain explicit. Culprit reads no live parameter
contents, defaults or application rows. The plan details and collected SDK/CLI/MCP output preserve this distinction.
Types without indexes retain an explicit empty index list; omitted or malformed catalog collections are rejected.
Bounded built-in aggregate/scalar expressions and grouping preserve this binding, including `COUNT_BIG` over a
filtered input. One closed parameter passthrough, `(SELECT * FROM @Rows AS r) AS d`, can retain the original physical
input alias `r`; native objects and every alias still require exact independent binding. Other nested queries,
changed inner projections or populations, unknown functions and ambiguous lexical modes remain unresolved.
For a qualified TVP, a complete serial native table scan can distinguish consumed input, rows kept by its filter and
statement output. Every aggregate, compute or sort ancestor needs its own exact native serial-execution proof.
Missing end-of-scan counters, repeated or parallel execution, seeks and early-stop paths retain
access/output context. Input volume alone does not establish harmful reuse or the cause of a spill.
The shared loop diagnosis can link an underestimated TVP access to material repeated inner reads in the same
selected actual plan. It requires original TVP binding and explicit serial counter populations; one observed
worker is insufficient. Healthy single-row seeks and unsupported or missing evidence receive no TVP loop verdict.
It does not recommend statistics on a TVP or assert that a different join would be faster.
A completely observed TVP overestimate can also narrow an oversized execution-grant investigation when it is
on the same memory-consuming branch. The grant and consumed input remain separate facts. Fresh compilation
and indexed temporary-table staging are candidate experiments outside production, with compilation, tempdb,
result correctness and runtime checked together; neither is applied automatically.
Available SQL Server parameter metadata retains names, types and explicit availability states. A native comparison
describes only compiled/runtime representations in the same selected actual plan; literals and new value hashes
are not retained. That difference alone establishes neither parameter skew nor harmful cached-plan reuse.
The derived report references exact definitions and omits duplicate SQL/XML and executable change SQL. Truncated
warehouse previews remain explicit recovery gaps; this mode does not fetch the missing native body automatically.
An actual SQL Server plan can also preserve the engine's verdict that unstable adjustments disabled memory grant
feedback. The shared insight keeps prior-execution granted memory separate from current grants, spills and pressure;
healthy feedback states and plans without matching runtime evidence do not produce this diagnosis. It requires no
additional source query and does not establish harmful parameter reuse.
Spill explanations distinguish a statement's memory request from its received grant in the same actual plan.
Receiving the requested amount, or more, establishes neither sufficient operator memory nor the spill's cause.
Add `--with-recovery-payloads` to either `read` or `analyze` to permit bounded native recovery reads. For example:

```sh
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis cached-plans --with-recovery-payloads --max-recovery-objects 2 --max-recovery-bytes 16777216
```

The optional object and byte limit flags require `--with-recovery-payloads`. Limits apply across all selected
families and native batches in this command, independently of warehouse response and projection-proof budgets.
Invalid limits fail before configuration or credential resolution. A recovery budget too small for the required
batches fails the command without downloading a partial selection or presenting truncated bodies as complete.

`tuning` explains one database-target `tuning` capture from `tuning-observations`. Native recommendations,
automatic tuning options, forced-plan counters and Query Store hints retain their exact source, scope and original
row references. Unknown scopes, unavailable definitions and native source failures remain distinct from warehouse
read gaps. Recommendation-time CPU comparisons and exact aborted-run counts do not establish current savings.
The analysis does not attach another capture's workload, infer a live query from an ID, or supply executable scripts.
Large script or hint previews use the same explicit, bounded recovery option described above.

`statement-work` reads database-target `statement-counters` captures. It preserves native query identities, point
clocks and reset qualification, and shares the scan's temporary-work explanation. Typed native metrics distinguish
block traffic and recorded I/O timing from internal-table and sort-pass counts. Exact integer counters survive
readback; missing metrics remain unknown. Matching a query ID does not attach SQL from a separately captured
definition. No mode reconnects to the monitored database.

Automatic analysis of these counters needs the SQL of the statements. It takes it from a capture of their definitions or
from the capture of the counters itself, as described below. For a statement without SQL it records the limitations
missing query definition and unknown statement origin. It does not run application-query findings from counters alone or
report a healthy empty workload. An Activity capture cannot supply the SQL merely through a matching query ID; original
source IDs are preserved. Standard schedules the counters of PostgreSQL 14 and later every five minutes. It doesn't schedule statement
definitions, whose cost PostgreSQL doesn't bound.

One read lists at most 5,000 statements of a database. A record carries up to a hundred of them, so the standard budget of
500 records is enough. If the server has more, the read chooses by total time, calls, blocks read and written, WAL and
temporary blocks, so a statement that is expensive in only one of these ways still arrives. It also keeps the number of
all statements and the sums of their work. The report then says how many statements are missing and what part of the time
they took. A missing statement is unknown and never counts as idle.
YugabyteDB makes the same choice for each node.

On PostgreSQL, only the first read and then one every two hours list all of these statements. The reads in between list
the statements that have run since the read before, at most 600 of them, with their totals of both reads. Culprit takes
the most expensive ones by time and the top 20 each by calls, blocks, WAL and temporary blocks. One record adds up what
the others did, so a share of the time always refers to everything that ran. A statement that doesn't run shows up only
every two hours. With 5,000 statements and a read every five minutes, the captures of a database add up to 83 to 87 MB a
day before compression. The report takes the work since the read before from this one capture. That work is exact unless
the server may have lost a part of it: it evicted statements, or somebody reset one of them. Then the report says that the
work is at least this much. After a reset of all counters or a restart of the server there is no earlier read to compare
with, so the next read lists all statements again. It also does if a full list didn't get to its end. The collector
remembers only IDs and numbers between two reads, never texts, in at most 8 MB for each database.
YugabyteDB does the same from the releases on that are based on PostgreSQL 15. Each node counts only what ran on itself,
so a read is compared only with an earlier one of the same node. If the address of the connection leads to another node,
that read lists all statements again. So does every read of an older node, which doesn't say since when it counts.

MySQL and MariaDB do the same with the digests of the selected schema. Work here means time, calls, rows examined, rows
changed and temporary tables on disk. The read asks the server how many digests there are and what all of them did. Only
if they don't fit does it rank them, which is one more pass over the server's digest table. If a read took the server
more than half a second, the next ones don't rank again: they use the limits of the last ranking until the next full
list. MySQL 5.7 can't rank, so it lists the digests that took the most time, and the report calls that a part.
The server's own table can be full too. Then the calls of new statements are only counted together, without a digest. The
report says how many calls that were, and how many since the read before. They belong to all schemas of the server.

PostgreSQL's counters have an ID for each statement and no SQL. To hand out one text, the server would load the file with
the texts of all statements. So the collector learns the SQL from the sessions. After a poll it asks `pg_stat_activity`
for the texts of the IDs that the poll saw and that it doesn't know yet, at most 50 statements and 256 KiB within 300 ms.
It doesn't ask if the poll took more than a second or was cut off. A failure costs only the SQL, and the capture of the
poll says why it's missing. The collector keeps the SQL of up to 5,000 statements of a database in its journal, with all
values masked. Each read of the counters then brings the SQL of its leading statements along, as far as it's known: the 20
with the most time and five each with the most calls, blocks, WAL and temporary blocks, together at most 32 KiB. If the
journal can't be read, the counters arrive without the SQL, and their capture says why.

Some statements stay without SQL, and the report counts their work without naming them:

- A session shows only its last statement. After a transaction that is the `COMMIT`, which hides the statement before it.
  In a test, 60 polls found the SQL for 96% of the time of the 100 heaviest statements if each was a transaction of its
  own, and for 54% if a `COMMIT` followed.
- If a client sends several statements at once, every session shows all of them, with the ID of the one that runs.
- A statement that a function runs shows the call of the function.
- The login needs `pg_read_all_stats` or `pg_monitor` to see the statements of other users.

The server keeps only the beginning of a long statement, by default 1 kB (`track_activity_query_size`). The report shows
it with an ellipsis and says that it's cut. A statement's ID is the same for every user, but two users can mean two tables
of the same name. If the SQL comes from the session of another user than the counters, the report says so.

Yugabyte points retain the observed node and native user/top-level statement context. Readback requires the same
qualified member, process generation and observation bounds. Scan summaries attach temporary work only when one
local native row supplies those dimensions; global or mixed-context groups do not inherit a representative row's
temporary counters. A process generation does not establish a counter-reset time.

MySQL and MariaDB scans retain statement-counter evidence from the same digest read, including exact error and
warning totals. A warning total counts warnings, not statements with warnings; an absent total remains unknown.
The Health panel starts folded and pages ten native points at a time. A disabled counter source stays unavailable
even when an independent slow-log source supplies workload evidence.

Operational file I/O rows also retain exact recorded governance stalls, logical catalog size, physical disk
allocation and the file's configured maximum as separate facts. Zero, unknown, not applicable and no fixed maximum
remain distinct. These observations establish neither free capacity, enabled autogrowth nor current pressure.
Governance stalls are not subtracted to manufacture physical storage service time. SQL Server collects the extra
columns through the same targeted read, with native version/platform guards; its changed query shape still needs
work-cost qualification. The app shows these facts in collapsed file details, keeping dashboard summaries concise.

`storage` explains the same Operational log, filegroup and tempdb reads used by a scan. Exact integer byte totals
survive saved snapshots and warehouse readback, including values above JavaScript's safe integer range. Capacity
thresholds use those original integers; the chart remains a display projection. The filegroup allocation covers
only writable online data files, while a separate `sys.database_files` census retains every visible file, including
read-only, offline and non-ROWS files. Native file types, state codes, growth settings and page counts remain
separate facts. A snapshot's maximum file size and FILESTREAM container usage do not become allocated data-file
bytes or free filesystem space. Tempdb allocation and object classes retain their shared scope. Hidden metadata,
missing row bodies and uncertain source shutdown remain explicit gaps; a visible catalog is not proof of complete
metadata visibility or current storage pressure. The Health evidence starts folded and pages ten points at a time.

`statement-grants` reads database-target `statement-grants` captures from `operational-samples` through the same
pure explanation used by scans. Each original cache entry retains its handles, offsets, generation, exact integer
counters and available statement text, separately from the native member, process generation and observation bounds
of its read. A matching query hash supplies no current request, execution-group, wait or pressure attribution.
Last/minimum/maximum values are not combined into a synthetic execution, and a balanced last execution or missing
cache row does not prove recovery. Native partial/unavailable coverage and warehouse decoding gaps stay distinct;
readable positive entries survive a gap without rewriting the original source header. Complete statement text that
exceeds the UTF-8 warehouse preview uses the same explicit bounded recovery option; no source query is executed.

`cache-entry-memory` explains selected native cache objects from `operational-samples`. Each object's bytes and
lookup/reference counters appear once even when several selected statements share it. Native cache lookups are
separate from execution and compilation counts. Different recorded cache-key attributes can explain separate
contexts for the same exact batch and statement; they do not establish wasted memory or current memory pressure.
The authenticated capture retains the exact original statement selectors. Missing selectors cannot trigger a
cache-wide search, and an ordinary snapshot cannot bypass selection or publish an empty selected-cache report.

Add `--cache-baseline EARLIER_RANGE` to `--analysis cache-entry-memory` to compare two original captures. Both
selections share the action's read budget and explicit recovery policy. Matching native entry incarnations allow
exact retained-byte and cache-lookup deltas. Additional SET contexts are described as newly observed in these
selected sets; the comparison does not establish cache creation, eviction, global growth or wasted memory.

Use `collect once --selection FILE` for an exact serialized `CollectionSelection`, with the normal output and
budget flags. The JSON file is limited to 1 MiB and replaces `--collection`, `--from` and `--until`. A cache-memory
selection uses `kind: "cache-entry-memory"` and a `focus` containing the original `NativeReadContext` and selected
`CachedStatementContext` values. Obtain those from captured source/definition evidence; a query hash alone is
insufficient. This investigation remains cost-unqualified and does not expand default scans.

`runtime-distributions` inspects a database-target `runtime-distributions` capture. Every distribution retains its
own native statement identity, observation clock, source, reset qualification and population. Native histogram
bounds and counts remain exact; an approximate percentile is not an individual execution time. Separate source
outcomes remain visible when a summary can be read but its histogram cannot. This mode does not construct a
synthetic workload, attach separately captured SQL or establish parameter-sensitive plan reuse.

`compilation` explains a database-target `query-compilation` capture through the same pure view used by scans,
the Health panel and MCP output. Exact counts and separate average, last and maximum compile-memory measurements
retain the complete native query identity and its lifetime. Collector read bounds do not replace native compilation
clocks. These records do not establish a current compiler, a memory owner or a selected-window compilation rate.
A capture keeps the 256 queries with the lowest query IDs and is partial if Query Store has more. If Query Store is off
or read-only, its old queries make a partial capture, and without any query the refusal names the setting.
On a server of your own, a capture also names the state of the database that its query IDs belong to, because after a
restore another query can have the same ID. Two captures of different states aren't compared.
Partial, unavailable and complete-empty evidence stay distinct; an empty
per-query selection cannot erase separately collected database-wide compilation totals.
Binding and optimization duration/CPU measurements stay separate. Native averages retain floating-point precision;
last measurements remain exact microsecond counts. They are not summed into total CPU or concurrent memory use.
Compilation-only reads inspect the native profile without discovering runtime replica groups. Runtime reads
independently retain their native membership authority. A successful empty catalog can use execution-group IDs
positively observed by the same fully drained bounded runtime summary, with unknown roles and incomplete inventory.
This `ObservedWindow` route uses seven source dispatches, including final native guards. It does not authorize
history-wide absence, an unpartitioned workload, tuning management or fallback after a failed catalog read.

Use `--compilation-baseline RANGE_SHA256` with `evidence analyze --analysis compilation` to compare two original
captures. Scans reuse an eligible saved baseline through the same pure comparison. Comparisons require matching
native database incarnations and full query identities, ordered native read bounds and compatible counters.
Missing entries, partial reads, changed counters and unknown native identity remain explicit gaps. A count increase
does not measure current compiler memory or compilation cost. SQL Server deployments without an acquired native
database incarnation cannot produce a qualified interval; a connection address is insufficient.

When a scan already holds a complete statement definition with the exact native query incarnation, its explicit
`OPTION (RECOMPILE)` policy can explain repeated expensive recorded compilation independently of runtime-window
comparability. The binding reuses acquired definitions and adds no source query. The same pure explanation accepts
retained authenticated policy evidence; previews, truncated SQL, matching query numbers and neighboring captures
cannot supply it. Standalone compilation-counter capture does not fetch statement definitions, so policy remains
unavailable without a separately selected definition range. An explicit policy is not proof of every individual compilation cause, harmful plan reuse,
concurrent compilers or current memory pressure.

Use `--definitions-range RANGE_SHA256` to select independently captured Query Store definitions for compilation
analysis. Linking requires the original logical database incarnation and complete native query identity. Counter,
baseline and definition reads share one budget and deadline while retaining their own receipts and clocks. A preview
cannot supply missing SQL; `--with-recovery-payloads` permits bounded hydration of the original payload.

`completed-spills` explains a `cached-runtime` capture using exact cache entries, plan generations and native completed
spill counters. It does not merge entries by query hash or attribute historical spills to a current operator. The
check `query-spills` adds the entries of one statement up and names it by its text, if the query history has it. Its
optional `--definitions-range` selects `cached-definitions` or `retained-plans` object definitions, independently from
the runtime capture. Missing SQL, partial native coverage and missing archive rows remain separate gaps.

Scans, Health and MCP reuse that explanation when a provider supplies an exact cache-entry read. Built-in automatic
acquisition still requires native cost and execution-owner qualification; an unavailable read is not a measured zero.
Retained actual plans also preserve separate per-operator page-server demand, read-ahead and LOB counters. Their
original runtime population does not identify a current request or establish page-server latency.

`page-server-reads` explains selected original Query Store runtime fragments through the same pure counter policy
as scans. It retains exact last/minimum/maximum page counts, native float averages/deviations, outcomes and replica
groups. Rows of different plans, outcomes or intervals never acquire a representative last execution or combined
deviation. Missing fields, native NULL, zero and an unavailable Hyperscale capability remain distinct. These facts
establish neither a current owner nor remote-read latency or local-cache hit rate.

Its optional `--definitions-range` links independently authenticated Query Store SQL by exact logical database and
native query incarnation. For this analysis, the primary range may also supply its own QueryDefinitions family;
both family reads share one cumulative budget and deadline. Previews are explicitly shortened, and incomplete
payloads require the existing bounded recovery option. Unresolved statement identities remain inspectable as
original capture positions, with no invented query ID. SQL and detailed qualifications stay folded in the UI.
The ordinary MCP scan view reanalyzes retained plan facts; an informational archive intake action remains separate.

`compiler-admission` explains an exact affected request and independently captured optimizer gateways. It preserves
native resource-pool identities, active/waiting counts and admission policy. The request's pool membership and
current compilation-memory holders remain unknown; gateway counts do not establish memory exhaustion. Scans retain
the gateway facts they already read. A focused collector selection binds the original request, statement and native
compute generation, stays within its declared budget, and remains cost-unqualified until native qualification passes.

After a completed compiler-admission answer, the controller can retain one separate compilation-history question.
It authenticates the original request and gateway captures before admission, then uses the existing compilation
reader on the server that the wait came from: the same member, process and updateability. This works on Azure SQL
Database and on a SQL Server of its own. A recovered wait keeps this owed context; it does not reopen the gateway question.

A source-classified log-governance request wait can instead owe one Hyperscale component question directly,
without a fabricated compiler prerequisite. Its original Activity receipt remains the basis after recovery.
The same recipe, cost-artifact, native-scope, scheduler and shutdown checks apply; an unqualified recipe cannot
open the source. The resulting component capture supplies context, not proof that the waiting query caused it.

The result becomes one retained capture pointer through the existing offline queue and atomic checkpoint update.
Restart reconciliation cannot replace an admitted read or clear an unconfirmed shutdown. Capturing history does
not establish a current compiler, memory owner or root cause; the original rows need their own bounded analysis.

`maintenance` explains current maintenance statements and their participation in blocking from an authenticated
activity capture. It reuses captured statements, request/session generations and native wait-owner relationships;
it does not query operation progress or locks again. Complete SQL identifies the operation, while missing SQL stays
unclassified. The report distinguishes a maintenance request waiting on another owner from a session running
maintenance that blocks captured requests. A session-level blocker does not establish which request acquired its
locks, especially when several requests share that session. Raw statement text stays in the original evidence;
the report carries references, explanations and explicit gaps. Full text outside the warehouse preview requires
the same bounded recovery option. This mode does not establish operation-specific resource consumption, an object
target or completed/paused/failed maintenance history from a current statement alone.

`blocking` reads a focused native blocking capture with `--analysis blocking`. It selects only original Activity
observations and uses the same pure graph and explanation as the SDK. Native session/request generations, every
reported owner, original evidence references and read boundaries remain separate. PostgreSQL's prepared transactions
are named by their transaction ID and GID. The placeholder 0 is one that the read couldn't name, not a session; a
same-session relationship does not identify an owning request. Missing archived rows, changed requests and unqualified original scope remain explicit
gaps. This analysis opens no source database and never replaces the original incident with a later baseline. Text
output limits displayed relationships and chains; JSON retains the full analysis within the caller's output cap.
The existing MCP `blocking` tool reads Live; it does not read an archive range.

`maintenance-progress` reuses live readers for PostgreSQL index builds, client VACUUM, ANALYZE, CLUSTER and VACUUM FULL,
and YugabyteDB index builds. A focused selection names the original Activity participant. Captures preserve native
object IDs, commands, phases and exact work counters. PostgreSQL blocks, tuples, bytes and phase fractions remain
separate from YSQL backfill estimates; a phase fraction is not whole-statement completion. Version-specific fields
remain unknown when unavailable. Missing original compute identity prevents matched historical attribution, and an
absent progress row never establishes completion. This investigation adds no ordinary scan query and remains
cost-unqualified.

Documented PostgreSQL concurrent-index waiting phases identify maintenance as the affected request: waiting for
writers, older snapshots or readers. The reported locker PID remains a historical numeric reference. A separate
blocking observation can establish current blocker generations; it cannot identify the historical locker or prove
that the earlier phase persisted. Existing lock-wait investigation handles that question; phase text alone cannot
authorize a new owner lookup. [Owned native cases](../dev/postgres/maintenance-waits.md)
exercise a held writer and a separately acknowledged completion through the same readers.

Use `maintenance-blocking` to explain an original maintenance-progress capture together with an explicitly selected
later focused-blocking capture:

```sh
culprit collect evidence analyze --config archive.json --range "$CULPRIT_MAINTENANCE_RANGE" \
  --analysis maintenance-blocking --blocking-range "$CULPRIT_BLOCKING_RANGE" --json
```

Both distinct ranges use the same archive configuration, cumulative evidence/recovery budget, cancellation owner
and deadline. Recovery payloads remain opt-in with `--with-recovery-payloads`; the second read does not receive a
new allowance. This command opens no source database. The shared SDK requires the exact same original Activity
focus, including its receipt, request generation and statement token, and verifies the native scope, role and clock
bindings of both captures. Contradictory or unordered inputs are refused. Text separates the historical progress
from the later blocking observation; JSON retains both authenticated contexts and their read gaps. Missing archived
rows remain missing, and original unverified scope is never repaired with the later capture. Neither equal PIDs nor
current SQL establish historical lock acquisition, maintenance-caused pressure or successful completion.

`current-request-work` explains MySQL/MariaDB current-statement counters and linked native stages using the same
reader as live progress. The focused capture rechecks the original member, process generation, session, statement
event and timer. Exact temporary-table, sorting, row and picosecond counters retain their native units; they do not
establish spill duration, memory pressure or the incident's cause. Stage absence, missing instrumentation, permission
refusal and unlinked stages remain distinct. The existing long-running incident can retain this evidence and its
history without treating a later missing request as a resolved explanation. Both warehouses, the SDK and CLI
`--analysis current-request-work` use the same pure report. The native investigation remains cost-unqualified.

PostgreSQL 14 and later use the same `current-request-work` path for native COPY progress. The existing progress
reader retains COPY direction and transport, database/relation OIDs and exact byte/tuple counters, bracketed by the
same native request checks. A zero total is an unknown denominator. COPY TO a query can have relation OID zero;
neither case supplies a completion percentage, ETA or bottleneck diagnosis. Original unverified scope stays
unverified, and a missing later progress row does not establish completion. This investigation remains
cost-unqualified; it does not execute application SQL.

Live progress preserves unavailable request evidence as unknown and continues polling. Only directly observed idle
state supplies `running: false`. Its bounded process-list fallback carries independent session context, without a
request-owned plan. The UI caches a plan only under an opaque native request key; equal SQL text does not establish
the same execution.

`replication` explains the original replication capture through the same pure report used by scans. It retains
SQL Server database, group and replica contexts separately; PostgreSQL sender, receiver and slot positions; and
MySQL/MariaDB channel, receiver and applier facts. Exact positions, native error codes, source availability and
clock provenance survive both warehouses and offline analysis. Offset-free native dates remain offset-free.
A last-commit age is not replay latency, a queue divided by an active-period rate is not a catch-up estimate, and
an inactive synchronized slot does not establish an abandoned consumer.

Use `evidence analyze ... --analysis replication` or read `--family replication-samples`. Every acquired point is
examined for supported native states before limiting detailed presentation. Original counts and source states stay
visible when a warehouse read is incomplete or the detail limit is reached. UI details are folded and paged; CLI and
MCP use the same explanation. A stopped channel without a recorded error does not establish manual intent or
promotion. A MySQL or MariaDB receiver that still tries to connect opens an incident if two complete reads in a row show
the same error, such as a refused login or a source that nobody reaches. One that stopped needs no second read.
Slot guidance uses read-only inspection; Culprit does not offer slot-drop SQL or an arbitrary retention
cap. This does not establish an application query responsible for replication delay. Source query shapes still
require native work-cost and cancellation qualification before automatic production admission.

`evidence analyze ... --analysis connection-outcomes` reads `operational-samples` and uses the scan's pure
connection/session report. PostgreSQL database sessions, lost-client connections, fatal/operator terminations and
recorded state times remain separate from MySQL/MariaDB server-wide attempts, aborted connections, error categories
and thread gauges. Exact counts, NULL/absent fields, native resets, original read bounds and unrelated source rows
survive archive readback. Server uptime cannot supply a counter lifetime. These aggregates do not identify a failed
query, login or service, and recorded session time is not completed-session latency. Analysis opens no database or
recovery payload. The CLI bounds printed details; MCP's existing `waits` response uses the same retained facts and
keeps native counts and incomplete coverage visible.

`jobs` explains a PostgreSQL/Timescale `--collection jobs` capture from `operational-samples`, using the same
public-view reader and pure explanation as scan diagnostics. Installed view/column identities, native read bounds,
owner visibility, logging and selected run-window limitations survive both stores. State totals remain distinct
from individual retained runs. Missing history never establishes that no job failed, and a recorded running state
does not identify the process or query responsible. Current job labels cannot establish historical ownership.
The collector reads the jobs by itself, on [every release](#configure-and-validate) of PostgreSQL. Read
[Timescale job coverage](providers/timescale.md#background-jobs) for what the login has to see.

The shared job execution projection distinguishes run summaries, steps, retries, error records and last-start
markers. It feeds scan history, the timeline, archived analysis and automatic `CulpritChangesV1` output. A native
Timescale history run with a run identifier and UTC clock can appear on the timeline. SQL Server Agent and
MySQL/MariaDB local timestamps remain visible in job details without an invented UTC placement. Job overlap is
context, not proof of a contributing query. Empty timeline output retains the assessment and its coverage gaps.

`cleanup` explains retained cleanup horizons and version-store observations through the scan's pure view.
PostgreSQL `cleanup` captures retain sessions, prepared transactions and replication slots, their separate data
and catalog horizons, comparable transaction distances and ties. Missing coverage metadata does not discard
positive holder observations; it withholds a qualified complete boundary. A previous statement or session label
does not identify the code that opened the retaining transaction.

Scheduled `sequences` captures open a capacity incident when at most 10,000 native increments remain and the
allocator is in the final tenth of its effective range. PostgreSQL measures from a noncycling sequence’s allocation
high-water mark, which can include cached values. MySQL and MariaDB measure from the column’s reported next
`AUTO_INCREMENT` value using the captured global increment. The incident retains the original row and step count.
An allocation failure requires a separate native error.

MySQL 8 keeps the size, the number of rows and the next number of a table for a day once somebody has asked for them.
Culprit's sessions ask for the values of now and store none. For that the server opens each table, so a table that a
change holds for itself has only its name in the answer, and the answer says which tables those are. MariaDB opens every
table as well, and there Culprit stops after a few that are held. An incident about a column that is almost full stays
open as long as nobody could look at its table. After a restart MySQL 8 reports the last number that was used until
somebody inserts a row, and from then on the next one again.

PostgreSQL 14 to 17 lock a sequence for whoever reads its value and keep the lock until the transaction ends, and all
sessions of a server share one table of locks. Culprit therefore lists the sequences without locking them and then
reads their values in small transactions, each with at most a twentieth of the places that are free in that table when
it begins and at most 500 sequences. It reads those first that can have used the most of their numbers since the server
last reset its statistics, and looks at 9,999 at most. A sequence that another session has locked, or for
which the server or the read has no room, keeps its row without a value, and the answer says how many there are and
why. PostgreSQL 18 lets go of each sequence at once.

SQL Server `operational` captures retain independent oldest-transaction and ADR/PVS observations. Native skipped-page
counters distinguish readable-secondary retention, the oldest active transaction, long snapshot scans, online
index rebuilds and the oldest aborted transaction where those columns are available. The separate
`transaction_not_cleaned` counter is threshold context, not evidence explaining large PVS. Off-row KiB excludes
in-row versions, native sequence values are not wall clocks, and skipped pages cannot be added into a retained
footprint or cleanup rate. See [Microsoft's PVS field definitions][pvs-fields].

The existing native queries also serve scans; no extra query is needed to retain these fields. Each scan source
keeps its own read bounds and publishes facts only after confirmed shutdown. An archive report uses its captured
acquisition bounds without inventing per-source clocks. Separate PVS and transaction reads cannot establish a
SQL owner by matching transaction numbers. Both warehouse paths retain the original source outcomes and facts.

`task-space` explains database-target task allocation/deallocation captures from `operational-samples`.
The collector asks for them on Azure SQL Database, on Azure SQL Managed Instance and on SQL Server from 2017 on. The
shared native owner is checked before, after and at completion, with the same one-second statement and five-second absolute limits. Boxed capture permits thirteen native queries
and Azure permits eight, and a list that is cut takes one more; stricter caller budgets are preserved. On a test server
one capture took up to 359 ms of CPU. It isn't asked on a schedule. It retains
exact page counters, native task tuples, request-check clocks and source coverage. The same pure view serves
scans and authenticated readback from either warehouse. Current checked SQL does not prove allocation ownership;
partial, unavailable and complete-empty sources stay distinct. The shared explanation distinguishes recorded
user-object, internal-object and mixed allocation/deallocation activity. Only four explicitly measured zero
counters establish a zero point; missing counters remain unknown, and neither a positive class nor deallocation
establishes a current footprint, spill, allocating statement or maintenance owner. Page-wait and task-space
explanations also appear as bounded entries in the MCP `waits` response without copying raw SQL or observations.
The dataset is opt-in and is not added to a default
fleet schedule. See [SQL Server task observations](providers/mssql.md#task-level-temporary-space-observations) for
the current source support and read budgets.

For ADX, select warehouse provider `adx`, its query endpoint/database and an independently named bearer profile.
Azure recovery uses the existing recovery adapter and profile shape. Neither route needs an ingestion identity.
The warehouse configuration excludes insert policy, and changing an insert quorum does not change the destination
identity. Recovery credentials need access to committed manifests and immutable projection indexes; complete inline
readback does not reread raw archived payloads. Missing large or precision-sensitive details remain explicit gaps.

Rows, requests, response bytes, proof bytes and archive-read caller wait have separate caps.
Archive work reports both `response_bytes` and `expanded_bytes`. Each capture spends the larger of the
warehouse response size and the decompressed definition size from the remaining read budget. JSON output is staged
under `--max-output-bytes` before writing, so an exceeded cap emits no truncated JSON document. Text output keeps
source qualification and a short explanation. An incomplete warehouse read returns exit code 2 with its gaps;
native partial coverage can remain even when warehouse retrieval succeeds. Native transports retain their own
bounded lifecycle after caller cancellation. Pure analysis and output follow the archive-read deadline.

## Configure and validate

The examples are [collector configuration](../deploy/collector/config.example.json),
[connection metadata](../deploy/collector/connections.example.toml) and
[Kubernetes resources](../deploy/collector/kubernetes.yaml). Replace every `REPLACE_...` value. Use a separate static
shard and recovery namespace for each owner. A physical pool or server must not be assigned to multiple shards.

`workspace` holds saved connection metadata and the independent native admission journal. `state` holds the outbox,
fleet, archive and analytical delivery journals and encoding scratch files. They must be distinct absolute paths. Both need durable
storage; persisting only the outbox loses part of the source ownership proof.

```sh
culprit collect service validate --config collector.json
culprit collect schema --store adx --format json > adx-assets.json
culprit collect schema --store clickhouse > clickhouse-schema.sql
```

Validation reads saved metadata, checks unattended authentication and configures the adapters. It acquires no tokens,
opens no database, object-storage or warehouse connections and creates no runtime state. `collect schema` generates DDL, mappings, canonical
queries and native ingestion assets without opening a workspace or applying anything to a service.

### A read-only replica

A replica runs its own sessions and has its own waits, memory and tempdb. The polls of the primary don't see any of
that, so observe a replica beside its primary, with a connection and a target of its own. SQL Server sends a connection
to a replica only if it asks for one with `applicationIntent`:

```toml
[connections.shop]
engine = "mssql"
environment = "production"
host = "REPLACE_SERVER.database.windows.net"
port = 1433
database = "shop"
auth = "entra"

[connections.shop-replica]
engine = "mssql"
environment = "production"
host = "REPLACE_SERVER.database.windows.net"
port = 1433
database = "shop"
auth = "entra"
options = { applicationIntent = "ReadOnly" }
```

| Replica | How to reach it |
|---|---|
| Azure SQL Database with read scale-out, in an elastic pool too: Premium, Business Critical, or Hyperscale with a high-availability replica | The host and the database of the primary, with `applicationIntent` |
| Named replica of Hyperscale | Its own database name and server. It needs no option |
| Always On availability group | The listener as the host and a database of the group, with `applicationIntent`. The group needs a [read-only routing list](https://learn.microsoft.com/sql/database-engine/availability-groups/windows/configure-read-only-routing-for-an-availability-group-sql-server). Without a listener, use the replica's own server as the host |

Give each connection its own target, with an `id` of its own. Replicas have their own compute, so a replica also gets
another `admission_group` than its primary. The databases of one pool still share a group on their replicas.

If a database has several replicas behind one name, the server chooses one for each new connection.

A server without a replica takes the connection to the primary and raises no error. Each poll then says that it shows
the sessions of the primary.

About a request that runs for long in a database without writes, the collector asks SQL Server whether it holds up the
replay of an availability group. The poll can't tell a secondary from a database that somebody set to read-only. The
answer can: then it says that the database is in no availability group. It doesn't know whether the database is a log
shipping standby, whose next restore would wait for the request, so it says that too.

The fleet view of a warehouse has one row for a database, and it shows the newest analysis of any connection to it. If
you observe a primary and its replica, the row can therefore show the replica while the primary has an open incident.

The Kubernetes and Helm examples copy the ConfigMap data during initialization. The collector reads the same
private, regular configuration file that validation checked, from a read-only mount at `/run/culprit`.
Roll out a new pod to apply a configuration or connection change. The Helm chart includes the ConfigMap checksum
in the pod template.

Keep the projected AWS or Azure identity token on a dedicated read-only volume so it can rotate during a run.
An Azure token is renewed while the last one is still in use, so nothing waits for the identity service unless that
token has expired. When a refresh fails, the collector goes on with its last credential until that one expires.
Use an absolute token path. Each refresh reopens that path and reads at most 32 KiB of token data. On Unix,
the two links used for a Kubernetes projection must stay under the token's parent directory. On a writable
local volume the projection must belong to root or the runtime user and exclude group and other write access.
Windows requires a regular token file. Configuration and credential files are always regular files.

The deployment example uses `{ "kind": "standard", "budget": ... }` and one shared caller budget.
The [Helm chart](../deploy/helm/culprit-collector/values.yaml) allows up to 15 seconds per operation,
1.5 seconds per statement, 10,000 snapshot rows and 8 MiB per page. Each recipe can impose tighter bounds.
Standard targets may omit `schedules`. The selected provider registration supplies
the applicable Baseline recipes. What only a whole server has, such as the jobs of SQL Server Agent, is read from the
target for that server and never from one of its databases. Omitting `monitoring`, or specifying only
`{ "kind": "standard" }`, uses the same default monitoring policy and `CollectionBudget`. Without a `budget`, a poll
lists up to 1,000 sessions and every other read takes up to 500 rows, or fewer if its recipe says so. A supplied
`budget` remains a complete `CollectionBudget`, and tighter values intersect every
selected source's own limits. It never grants admission.

Watch a server and its databases with one collector. Both targets see the same requests, and one trouble then ends up as
one incident:

- What happens to a request, such as a lock or a long statement, belongs to its database. If that target doesn't answer,
  the server opens the incident and keeps it until it's over.
- What the whole server lacks, such as memory or workers, belongs to the server, and that incident names the database of
  each request. A database that sees it first opens an incident at once. As soon as the server has its own, the first one
  ends and names it, and the database opens no other one for as long as the server's is open.

Two collectors don't know of each other, so each of them opens an incident for the same trouble.

The service restores issued measured approvals and checks each selected provider's source-owned validated safety
policies. Only applicable profiles whose existing native reader enforces the original scope before source work
are enrolled. A bounded safety policy is distinct from measured native CPU, I/O or grant cost. Unsupported,
unqualified, retired, conflicting or unavailable profiles remain coverage gaps; a small fixture or a returned-row
cap never promotes one. The same policy applies to every provider, including injected registrations.

The current built-in Standard baselines include Activity and Settings on PostgreSQL, MySQL and MariaDB. On YugabyteDB
they include Activity.

On PostgreSQL, YugabyteDB, MySQL and MariaDB, a read that the collector starts by itself goes to every release, also to one
that is newer than Culprit. Such a server gets the statements of the newest release in the table and the limits of the nearest one that was measured.
A read that would cost more than its limits stops. Two kinds of reads leave servers out: those that need something that
came with a later release, and those whose cost nobody has measured. SQL Server has its own rule, below the tables. On the
other engines, a read goes only to the releases that it was run on: it was complete there, it named the same rows as on
the others, and its cost was measured.
A server that is left out is refused, and the refusal names the releases that the read goes to. What the maker of a build
adds to the version changes nothing: `8.0.46-0ubuntu0.24.04.3`, Percona's `8.0.36-28` and `8.0.36-commercial` are MySQL 8.0.
A database that only calls itself MySQL, such as TiDB, Vitess, OceanBase or MatrixOne, is refused:

| Read | PostgreSQL 14 | PostgreSQL 15 | PostgreSQL 16 | PostgreSQL 17 | PostgreSQL 18 | PostgreSQL 19 |
|---|---|---|---|---|---|---|
| `postgres.statement-counters` | yes | yes | yes | yes | yes | yes |
| `postgres.operational` | yes | yes | yes | yes | yes | yes |
| `postgres.instance-operational` | yes | yes | yes | yes | yes | yes |
| `postgres.settings` | yes | yes | yes | yes | yes | yes |
| `postgres.tables` | yes | yes | yes | yes | yes | yes |
| `postgres.indexes` | yes | yes | yes | yes | yes | yes |
| `postgres.replication` | yes | yes | yes | yes | yes | yes |
| `postgres.sequences` | yes | yes | yes | yes | yes | yes |
| `postgres.cleanup` | yes | yes | yes | yes | yes | yes |
| `postgres.transaction-metadata` | no | no | yes | yes | yes | yes |
| `postgres.subscription-writers` | no | no | no | no | yes | yes |
| `postgres.activity` | yes | yes | yes | yes | yes | yes |
| `postgres.blocking` | yes | yes | yes | yes | yes | yes |
| `postgres.timescale-jobs` | yes | yes | yes | yes | yes | yes |
| `postgres.native-failures` | no | yes | yes | yes | yes | yes |
| `postgres.current-request-work` | yes | yes | yes | yes | yes | yes |
| `postgres.readable-secondary-recovery` | no | yes | yes | yes | yes | yes |

Five reads leave out releases. `postgres.readable-secondary-recovery` needs the setting
`stats_fetch_consistency` from PostgreSQL 15. `postgres.transaction-metadata` needs `pg_stat_get_backend_subxact` from
PostgreSQL 16. `postgres.subscription-writers` needs the conflicts that a subscription counts since PostgreSQL 18.
`postgres.statement-counters` needs the columns that `pg_stat_statements` has since PostgreSQL 14. `postgres.native-failures`
reads [the log through the connection](#the-log-through-the-connection), and its cost wasn't measured on PostgreSQL 14.

Those that were measured last cost a server this much, at most. The smallest server had 100 tables and the largest 20,000,
and a read that the server had to answer from its disk counts too:

| Read | Processor time | Time in all |
|---|---|---|
| `postgres.sequences` | 1.9 s | 4 s |
| `postgres.timescale-jobs` | 0.5 s | 0.7 s |
| `postgres.cleanup` | 0.05 s | 0.3 s |
| `postgres.replication` | 0.05 s | 0.2 s |
| `postgres.operational` | 0.05 s | 0.2 s |
| `postgres.instance-operational` | 0.05 s | 0.2 s |

Only `postgres.sequences` needs that much because of the tables, and the collector reads it once an hour.
`postgres.timescale-jobs` was measured with TimescaleDB 2.28.3 on PostgreSQL 15, 2.31.0 on 17, and 2.32.3 on 16 and 18.
TimescaleDB has no version for PostgreSQL 19 yet, and PostgreSQL 14 gets the limits of 15 without a measurement of its own. The
most is PostgreSQL 18 with 500 jobs and 100,000 finished runs. With 300,000 runs, each release took 0.3 s of processor time or
less, because the read looks only through the newest ones. With 10,000 runs of 50 jobs, it was 0.15 s or less. The collector
reads the jobs every five minutes, so even the most is 0.2% of one processor core. A longer period would save little and show a
failed job later. On a server without TimescaleDB it sends only seven short statements and says that there are no jobs to read.

Four reads are questions that an open incident asks about one session, so they have no schedule: `postgres.blocking`,
`postgres.current-request-work`, `postgres.transaction-metadata` and `postgres.readable-secondary-recovery`. They were
measured on PostgreSQL 18.7 while each of these troubles was there, on servers with up to 1,100 sessions and 20,000 tables.
`postgres.transaction-metadata` cost the most, 0.15 s of CPU and 0.3 s in total with 1,100 sessions. The others cost at most
0.04 s of CPU and 0.1 s in total. The other releases get the same limits.

`postgres.statement-counters` needs `pg_stat_statements` 1.9 or later with all the columns that Culprit knows of its version.
PostgreSQL 14 and later bring one, and an upgraded server that still has an older one of them is read as well.
Versions 1.9 and 1.10 don't say since when the server has counted a statement. But they say how often the server evicted
statements. If that number hasn't changed between two reads, a statement that is in both has counted on, one that is only
in the later one is new, and the work of both is exact. Otherwise a statement may have been evicted and come back, so its
work is at least the difference.

| Read | MySQL 8.0 | MySQL 8.4 | MySQL 9.7 | MariaDB 10.6 from 10.6.19 | MariaDB 10.11 from 10.11.9 | MariaDB 11.4 from 11.4.3 | MariaDB 11.8 | MariaDB 12.3 |
|---|---|---|---|---|---|---|---|---|
| `mysql.native-failures` | from 8.0.22 | yes | yes | no | no | no | no | no |
| `mysql.group-replication` | yes | yes | yes | no | no | no | no | no |
| `mariadb.galera` | no | no | no | yes | yes | yes | yes | yes |
| `mariadb.thread-pool` | no | no | no | yes | yes | yes | yes | yes |
| `mysql.group-member-log` | from 8.0.22 | yes | yes | no | no | no | no | no |
| `mysql.replica-writers` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.conflict-losers` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.activity` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.blocking` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.metadata-lock-context` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.deadlock-history` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.current-request-work` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.operational` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.replication` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.settings` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.statement-counters` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.tables` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.indexes` | yes | yes | yes | yes | yes | yes | yes | yes |
| `mysql.sequences` | yes | yes | yes | yes | yes | yes | yes | yes |

Earlier versions of MariaDB 10.6, 10.11 and 11.4 don't have `server_uid`, which tells one server from another, so they are
refused. So are releases older than those in the table.

This is the most that these reads cost a server that was measured, with up to 1,000 busy sessions, 45,000 kinds of
statements and 20,000 tables. A read that the server had to answer from its disk counts too:

| Read | How often | Processor time | Time in all |
|---|---|---|---|
| `mysql.activity` | 1 minute | 0.06 s | 0.08 s |
| `mysql.statement-counters` | 5 minutes | 1.8 s | 1.8 s |
| `mysql.operational` | 5 minutes | 0.8 s | 0.8 s |
| `mysql.native-failures` | 5 minutes | 0.1 s | 0.1 s |
| `mysql.replication`, `mysql.settings`, `mysql.deadlock-history` | 5 minutes | 0.02 s | 0.02 s |
| `mysql.group-replication`, with three members | 5 minutes | 0.01 s | 0.02 s |
| `mariadb.galera`, with two nodes | 1 minute | 0.01 s | 0.01 s |
| `mariadb.thread-pool`, with 128 groups and 1,000 sessions | 1 minute | 0.01 s | 0.01 s |
| `mysql.sequences` | 1 hour | 3.3 s | 6.7 s |
| `mysql.tables` | 6 hours | 2.9 s | 6.6 s |
| `mysql.indexes` | 6 hours | 2.8 s | 6.2 s |

These are numbers of MySQL 8.0 and 8.4 and MariaDB 10.11 with 100 to 20,000 tables, and of MariaDB 11.8 with 100 to 10,000.
`mysql.statement-counters` was measured on MySQL 8.4 and MariaDB 10.11 with 500 to 45,000 kinds of statements, and
`mariadb.galera` and `mariadb.thread-pool` on MariaDB 10.11 and 11.8. These two wrote nothing to the server's log in the
rounds where nothing else ran; it wasn't counted beside other work. The other releases get the limits of the nearest
measured one of the same product.

Six reads are questions that an open incident asks, so they have no schedule. `mysql.blocking`,
`mysql.metadata-lock-context` and `mysql.current-request-work` were measured on MySQL 8.4 and 9.7 and MariaDB 10.11 while
each of these troubles was there, on servers with up to 5,500 connections and 10,000 tables. `mysql.blocking` cost the most,
0.19 s of processor time and in all on the largest MariaDB. The others cost at most 0.03 s of processor time and 0.07 s in
all. What they wrote to the server's log isn't known, because the planted load writes to it at the same time.
`mysql.group-member-log` was measured on MySQL 8.4 in a group that one of its three members had left. It cost less than
0.01 s.

The other two ask for logins. For `mysql.replica-writers`, MariaDB goes over all its sessions for each login. With 200
logins and 1,000 sessions, it took 0.3 s of processor time and in all on MariaDB 10.11. MySQL has an index for it, and took
at most 0.03 s of processor time and 0.04 s in all on 8.4 and 9.7. With 1,000 logins, MariaDB 10.11 had no answer within
half a second. The statement ends then, and the incident says that it has no answer. `mysql.conflict-losers` was measured
while ten logins changed the same rows on two members all the time. On MySQL 8.4 and 9.7, in a group of three members with
1,000 logins, it took 0.04 s in all. On MariaDB 10.11, in a cluster of two members with 200 logins, it took 0.09 s. What
these two wrote to the server's log isn't known either, for the same reason.

Culprit's tests send every read to a server of each release in the table except MariaDB 11.4. Nobody has run or measured
them on that one or on Aurora MySQL 3.

Not every one of these reads was complete, and each one said so:

- `mysql.activity` lists up to 1,000 sessions, and `mysql.operational` the 4,000 files and the 4,000 tables with the most
  work.
- Right after its start, a MariaDB with many tables needs too long for `mysql.tables`: 11.8 gave 5,250 of 10,000 tables, and
  10.11 gave 6,250 of 20,000. There `mysql.indexes` lacked a third of its rows as well. From the third read on, both were
  complete.
- `mysql.sequences` finds `AUTO_INCREMENT` columns with nearly no numbers left. Right after its start, MariaDB 10.11 gave it
  the columns of 5,750 of 10,000 tables, and of 7,000 of 20,000. With 20,000 tables, only the fourth read was complete.
  MariaDB lists the tables by their names, so such a column can come to light a few hours late then. An incident about
  one that a part of the list lacks stays open.
- `mysql.native-failures` takes 128 entries of the server's error log. Errors come before warnings and notes, and of each
  error code the newest one comes first. An error stays unseen only behind 128 other codes, or if the server drops it from
  its log within five minutes.

| Read | YugabyteDB 2025.2 | YugabyteDB 2026.1 |
|---|---|---|
| `yugabyte.activity` | yes | yes |
| `yugabyte.operational` | yes | yes |
| `yugabyte.statement-counters` | yes | yes |
| `yugabyte.tables` | yes | yes |
| `yugabyte.indexes` | yes | yes |
| `yugabyte.node-work` | yes | yes |

`yugabyte.activity` reads the sessions of one node and asks who waits for whom. It says which node that was. Releases
before 2026.1 have no function for it (`yb_get_local_tserver_uuid`), so Culprit takes the name from the node's own session
history, or from the entry of `yb_servers()` with the address and the port that this server listens on. If neither shows it,
a poll goes on without the name, and a capture that counts the work of one node is refused, because nobody could tell its
next answer from another node's. A poll that ends on another node, or after a restart, is thrown away. Any node of a
primary cluster may be written to, and one of a read replica cluster may not. The poll doesn't know which one it read,
so its capture says that this isn't known. On a node with two processors a poll took 0.3 to 0.75 seconds of CPU. Most
of it is the new session, for which YugabyteDB fetches its catalog from the master. A node without a free processor
doesn't always answer within the second that a statement may take, and then the poll fails and the next one asks again.

YugabyteDB takes waiting requests out of its lock view for a moment, up to 0.8 seconds, about 30 and 60 seconds after their
wait began. If somebody who waited in the last poll is missing there and their session still waits for the storage, Culprit
asks the view once more after 1.5 seconds. So such a moment doesn't end an incident.

Each node counts its own statements, so `yugabyte.statement-counters` is about the node that answered. Its tables and
indexes are those of the whole database, and only how often an index was read is about that node.

Every five minutes, `yugabyte.operational` asks for everything that opens an incident by itself: slow storage, long waits,
memory at its limit, and statements that the server ended. Beside a busy workload such a read took up to 2.6 seconds on one
node and 3.4 seconds in a cluster of 18. One of its questions goes to all nodes, and another one never takes less than half
a second: the server waits that long by itself before it says how busy its processors are. That costs it no CPU.
If a request waited and nobody on this node knows why, up to five more questions go to four other nodes each, or to more in
a cluster of more than 21. A node that hangs keeps such a question waiting for up to five seconds, whatever the limit of a
statement says. Nobody asks the nodes after it then, and the rest of the read stays complete.
If the node has no free processor for such a long time that a statement reaches its limit, the read can fail as a whole. The
collector says so, and the next one asks again five minutes later.

What these reads cost on both releases, on one node and in a cluster of 18 nodes. All of those shared the four processors of
one machine, which no real cluster does, so these are the highest numbers and not the usual ones. The busy workload kept 92 to
97% of the processors at work:

| Read | CPU of the whole node | Slowest statement | Beside the busy workload |
|---|---|---|---|
| `yugabyte.activity` | 0.21 to 0.40 s | 0.15 s | 0.77 s |
| `yugabyte.operational` | 0.24 to 0.42 s | 0.53 s | 1.24 s |
| `yugabyte.statement-counters` | 0.21 to 0.35 s | 0.10 s | 0.71 s |
| `yugabyte.tables` | 0.13 to 0.20 s | 0.09 s | 0.44 s |
| `yugabyte.indexes` | 0.21 to 0.34 s | 0.17 s | 0.89 s |
| `yugabyte.node-work` about the node itself | 0.06 to 0.21 s | | 0.18 s |
| `yugabyte.node-work` about another node | 0.20 to 0.23 s, in its session alone | | 0.80 s |

Every one of these reads got its answer. Most of the CPU goes to the new session, for which the server fetches its catalog. A
statement may take one second, and 1.5 seconds in `yugabyte.node-work`. In `yugabyte.operational`, the question why requests
waited has two seconds, and the one about the memory and the processors of all nodes has six. So on a node without a free
processor the server can end a statement, and then the read says so. `yugabyte.node-work` comes only with an incident, once, and
it doesn't wait for a quieter moment, because the node forgets what it knows. If the node that it is about hangs, it waits up to
five seconds for it.

These reads ask the server in shorter questions than before what it is and what it has. So a read of the tables costs a node of
2026.1 half as much CPU, and one of the indexes 0.22 instead of 0.38 seconds. Beside the busy workload, their slowest statements
took 0.36 and 0.65 seconds there instead of 0.82 and 0.93.

The settings of YugabyteDB aren't in the table, because no saved settings can be compared for it yet.

On SQL Server a release counts as a whole. **The collector polls by itself on:** SQL Server 2017 and later, Azure SQL
Database and Azure SQL Managed Instance. Microsoft no longer maintains the releases before 2017. A newer release has
the same limits, also if nobody has measured it yet.

The question who waits for whom comes last. If it alone runs out of its second, the poll keeps its sessions, says that
nobody knows for whom they wait, and the next poll asks again. After two such answers in a row, or if the login lacks the
right `yb_db_admin`, the question rests for five minutes. Each poll and each incident then says so, and from when on it's
asked again.

The reads of MySQL and MariaDB also run on a server that takes no writes, as most replicas do.
A completed Settings read uses these normal-path dispatch ceilings, including session setup:

| Settings profile | Native dispatch ledger | Statement / total timeout |
|---|---|---|
| PostgreSQL | 6: setup 1, initial metadata/member 2, allowlisted settings 1, final metadata/member 2 | 1 second / 5 seconds |
| MySQL / MariaDB | 18: setup 7, initial metadata 5, global variables 1, final metadata 5 | 1 second / 5 seconds |

PREPARE and EXECUTE are charged separately where used. Stricter caller limits still apply, and emergency cancellation
or connection-retirement work is reported separately from a successful source ledger. These are limits on admitted
work, not proof of zero impact or measured production CPU, I/O or memory cost.

On SQL Server and Azure SQL Database, Standard enrolls the applicable guarded baselines by default.
Before a scheduled index inventory, the collector asks once whether it can read usage for that database.
A permission denial leaves index definitions and sizes available. Coverage names the missing right and
the collector leaves usage unknown. A timeout or cancellation stops the read.
Run `culprit collect service validate` with the intended configuration to inspect the effective jobs and gaps.
Check live coverage after activation. For example, Azure SQL deadlock polling needs an administrator to
provision the [database event session](providers/mssql.md#azure-sql-deadlock-events) before it can read graphs.
The collector never creates the session. A missing or stopped session leaves deadlock evidence unavailable. A second,
optional session has the [errors of a database](providers/mssql.md#azure-sql-failures). Without it, the service names it
once in a `monitoring-gap` event with the reason `refused`, and all other reads go on.

The [driver patch](../dev/check-vendored.py) keeps the SQL Server reader responsible for observing cancellation
across message boundaries. The [active cancellation tests](../crates/engines/mssql/provider/src/read/admission_prerequisites.rs)
exercise a deadline and a dropped read. Unconfirmed shutdown blocks further work against the affected source.

For explicitly scheduled work, choose `{ "kind": "explicit" }` and supply the target's schedules. Their existing
optional `budget` uses `CollectionBudget` defaults when omitted. Explicit mode still refuses an empty schedule
list, and Standard mode preserves supplied schedules. Neither mode changes native ownership, pressure,
cancellation, cooldown, recovery-debt or credential guards.

Standard requests a 60-second period for bounded activity and deadlock polls, two minutes per Query Store
step, an hour for statistics and sequences and six hours for the rest of the catalog inventory. Other baselines start at
five minutes, and at one minute if an incident of theirs can't wait longer, like a stalled thread pool or a lost Galera
cluster.
These are healthy scheduling targets. The planner accounts for the workspace and each shared resource.
Runtime admission reserves time for startup, the full source timeout and shutdown before the next incident
deadline. Elapsed time, statement count, transferred bytes and available native CPU and logical read counters
can delay background work. A conflicting or infeasible
resource assignment stays unscheduled. The service emits a typed `monitoring-enrollment` JSON event, bounded
text details and the metric `culprit_collector_monitoring_gaps`. Missing standard coverage doesn't make the collector
unready. When nothing is admitted, archive delivery and retained analysis can continue. Interval-discovery work for Query
Store history requires separate qualification; an approval for its capture alone does not authorize that work.

A server can also refuse a read that is enrolled, for example because its release isn't one that the read is approved
for. That read alone rests, and it is tried again now and then. The service names it once in a `monitoring-gap` JSON
event with the reason `refused` and the cause, and counts it in `culprit_collector_monitoring_gaps` until the server
answers. After a restart it is named again with its first attempt.

Each read declares the right that its login needs, by the name that the server has for it on each kind of platform. When
the server refuses the read, the gap, the investigation and the incident name that right. Culprit never grants it. A
refusal that no right of the read explains, for example a login without access to the database, keeps its own reason.
`culprit_collector_schedule_refused{…,reason,needs}` is 1 for a schedule until the server answers it. `reason` is
`missing-right`, `unapproved-release`, `switched-off` or `not-set-up`, and `needs` names the right, the approved releases,
the setting or what somebody has to set up.

A few reads need something that an administrator sets up only for them, for example [a function that reads the log of
PostgreSQL](#the-log-through-the-connection). A server without it is as it should be, so nothing has failed: the event has
the status `complete`, and `culprit_collector_schedule_native_coverage` is `unavailable`. The reason in
`culprit_collector_schedule_refused` is then `not-set-up`. The gap names the missing step once and says what it is good for. The
collector asks again after 5 minutes, and then less often, up to every 15 minutes. So it uses what you set up without a restart. A
right that is missing for any other read is still a failure.

Three reads exist on Azure SQL Database only: the resource history, the deadlock history and the logged failures of one
database. An address doesn't say which product answers, because each can have a name of your own. So they ask the server
for its edition first, and they send nothing else to another product. The read is complete with that answer, also if you scheduled it yourself:
the event has the status `complete` and says that this kind of server doesn't have what the read asks for, and
`culprit_collector_schedule_native_coverage` is `not-applicable`. That's no gap, and it doesn't make the collector unready.
The read isn't tried again until the collector or the server starts anew. The collector learns of a new start of the server
from the other reads of the same database.

Many reads ask several views, and a server can refuse some of them and answer the others. Such a read goes on. In its
result, each refused source has the right for this one view in `missing_right`, with the kind `named`. The report shows
its name. If nobody knows which right is missing, the kind is `not-known`.

A saved connection that can't be used stops only its own targets. That can be a missing connection, one of an engine
that this build lacks, or a sign-in that can't work unattended. The start names each such target in a gap
`connection-unusable` with the cause, sends nothing to its server and goes on with all others. Correct the connection
and restart the collector. If no connection can be used, the start ends with the first cause. A connection that the
start accepts, but that can't say which reads its engine has, is still read, and the collector asks it again after each
of its reads. Once it can say so, the event `connection-usable` names it and the metric leaves it out. Set an alert on the
metric `culprit_collector_unusable_connections`: it counts only the connections of which nothing is read, and `/ready`
doesn't show them. The metric `culprit_collector_monitoring_gaps` counts their targets together with every read that
isn't enrolled or that a server refuses, and with every server whose [log isn't read](#scheduled-postgresql-log-pickup).
`culprit collect service validate` still fails on the first connection that is wrong.

An inventory may add targets and schedules to a saved state, and it may leave targets out. New ones start like those of a
new collector. A target that is left out takes its progress and its open questions with it, and everything that was
collected of it stays in the archive. If it comes back later, it starts over. The others keep their progress. Automatic
periods follow the number of targets, because the targets share the same time: with more of them each read comes less
often, and with fewer it comes more often again.

If the last read of a target that left may still run on its server, the other databases of its pool wait until it has
ended, as if the target were still in the list. An inventory that gives a saved target another connection, or that
changes or drops one of its schedules, is refused, so no progress and no pending work is lost. Give such a target a new
`id` instead: then it starts over.

Credential profiles are independent from source and destination selection. The example names four Azure profiles:
`source`, `recovery`, `analytics` and `ingestion`. `source_credentials` maps saved connection names to their own
unattended authentication profiles;
password-authenticated connections still use their saved password environment references. Recovery's `credential`,
ADX's query `credential` and `delivery.credential` can select different managed or workload identities. In Event Grid
mode, `delivery.credential` authenticates staging Blob writes. Explicitly selecting
the same profile reuses that credential owner and its audience caches. Nothing inherits a different role's identity.
A fleet may mix Azure and AWS sources without sharing identities. Delivery-only mode neither resolves source profiles nor requires saved source connections.

For ClickHouse, replace `target` and add a password profile:

```json
{
  "target": {
    "kind": "clickhouse",
    "query": {"endpoint": "https://warehouse.example:8443", "database": "culprit"},
    "credential": "clickhouse",
    "write": {"insert_quorum": null}
  },
  "credentials": {
    "clickhouse": {"kind": "password-environment", "username": "culprit", "variable": "CULPRIT_WAREHOUSE_PASSWORD"}
  }
}
```

Merge that profile into the existing `credentials` object; keep the separate recovery profile. The password's value
is read only when opening the sink. It is sent in an HTTP header, never a URL, serialized configuration or error.
HTTPS is required except for literal loopback fixture endpoints. Redirects and host proxies are disabled. The
ClickHouse adapter does not depend on Azure authentication or Azure Blob; the service's chosen recovery transport
remains independent of its analytical destination.

### Recovery providers

Recovery configuration names a provider and gives it native options; the collector does not interpret bucket,
container, identity or endpoint fields. The built-in providers are `azure-blob` and `s3`. Their Cargo features,
`recovery-azure` and `recovery-s3`, are independent of `store-adx` and `store-clickhouse`. For example:

```json
{
  "recovery": {
    "provider": "s3",
    "options": {
      "bucket": "culprit-private-recovery",
      "region": "eu-west-1",
      "prefix": "pilot/shard-0",
      "expected_owner": "123456789012"
    },
    "credential": "archive-aws"
  },
  "credentials": {
    "archive-aws": {"kind": "aws"}
  }
}
```

For collector recovery, omit `profile` or set it to `null` to use the process's AWS identity. The collector reads
the AWS credential environment variables at startup and keeps the selected source and any injected keys for the
life of the provider. It tries these sources in order.

1. Environment credentials from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, with `AWS_SESSION_TOKEN` for
   temporary keys supplied by the deployment. Set `AWS_CREDENTIAL_EXPIRATION` to the RFC 3339 expiration
   timestamp for temporary keys. A deployment that injects temporary keys without that variable must replace
   them before they expire.
2. Web identity from `AWS_ROLE_ARN` and the projected token file at `AWS_WEB_IDENTITY_TOKEN_FILE`. On EKS, annotate
   the pod's service account with `eks.amazonaws.com/role-arn` and configure the role to trust that service account's
   OIDC identity. Without the EKS webhook, set both variables and mount a readable, rotating token with
   the `sts.amazonaws.com` audience at the configured path. Keep the token on local storage such as a Kubernetes
   projected volume, since a token path on a network filesystem can stall authentication. Set `AWS_REGION` or
   `AWS_DEFAULT_REGION` to use a regional STS endpoint.
3. The EC2 instance profile, when the container can reach the fixed IPv4 IMDSv2 address `169.254.169.254`.
   Containers may require the instance's metadata response hop limit set to 2. Set
   `AWS_EC2_METADATA_DISABLED=true` to disable this source.

The chain advances when a source is unconfigured. A configured source that fails reports an authentication error.
Web identity and instance credentials refresh in memory. An idle process keeps its last cached credential protected
in memory until its next lookup or exit. Named AWS profiles and RDS IAM database tokens use the
AWS CLI, which the stock collector image lacks. In that image, use an unnamed AWS profile for S3 recovery and a
different authentication method for the database. Credentials and session tokens stay out of configuration and errors.
Culprit's programs install no logger. Embedding hosts must filter out the `ureq`, `ureq_proto`, and
`tokio_postgres` target prefixes in their `log` sink. `ureq` emits request and response metadata at DEBUG, and
`ureq_proto` dumps wire headers and body bytes at TRACE. These records can expose signed headers, short-lived
cloud credentials, and webhook secrets. `tokio_postgres` emits SQL statements and bound parameter values at DEBUG
for both PostgreSQL and YugabyteDB connections.
Hosts must also filter out the `tiberius` target prefix in their `tracing` subscriber and their `log` sink.
`tracing/log` can forward events when no subscriber has been installed, and `tracing/log-always` forwards them
even with a subscriber. Tiberius emits the server's own error sentence at ERROR, informational messages at DEBUG,
and decoded row data at TRACE. Filter by the original target prefix at the logger or bridge intake so other host
targets retain their configured levels. The `tracing-log` bridge keeps the original target in a separate
`log.target` field. Hosts that treat peer names and handshake metadata as sensitive should also filter the
`rustls` target prefix. Rustls can log peer names at DEBUG and handshake metadata at TRACE.

Provision the private bucket separately. Derived AWS endpoints require the expected 12-digit owner account and sign
that constraint on every request. S3-compatible storage accepts an explicit trusted HTTPS origin through `endpoint`;
HTTP is restricted to loopback fixtures. Native object writes sign exact payload hashes and conditional headers;
redirects and proxies are disabled. A precondition failure is distinct from an ambiguous conflict or transport error.
An upload owns its opened file through native completion, including when its caller is cancelled.

Restrict access to this shard's prefix and the required GetObject/PutObject operations. Keep public access blocked,
require TLS, configure bucket encryption and any required KMS permissions, and retain the evidence for the required
recovery period. Do not expire or delete recovery objects while the collector still relies on them. Use CloudTrail
S3 data events or equivalent storage audit logs to investigate writes. Account for PUT/GET requests, retained bytes,
KMS requests and cross-region/cloud egress, particularly when S3 recovery feeds ADX. These fixtures do not establish
managed AWS durability, IAM or networking guarantees.

Embedders implement `RecoveryProvider` and register it with
`CollectorRuntime::empty().with_recovery_provider(...)` (or add it to the defaults). The provider receives an
explicit `CredentialResolver`; `CollectorRuntime::with_credentials(...)` injects an embedding profile registry.
Neither recovery nor destination adapters discover identities. `ObjectRecoveryStore` implements immutable payloads,
ETag-fenced commits and restart recovery once over `ObjectTransport`; Azure and S3 implement only native object I/O.
The same runtime instance owns validation, initialization and service execution. Normal startup never initializes a
missing namespace. Recovery fencing cannot stop an orphan database query; source admission remains independent.

`python3 -B dev/smoke-s3.py` runs the same recovery contract as Azure Blob against an owned, digest-pinned RustFS
fixture, then verifies real ClickHouse delivery and publication after restarting S3-backed recovery. Synthetic
credentials and loopback ports are local to the fixture; both containers and their volumes are removed on exit.
This complements `dev/smoke-delivery.py` (Azurite), `dev/smoke-clickhouse.py` and the final live ADX qualification.

### ADX delivery modes

Queued ingestion is the default when `delivery.transport` is omitted:

```json
{
  "target": {
    "kind": "adx",
    "query": {"endpoint": "https://CLUSTER.REGION.kusto.windows.net", "database": "culprit"},
    "credential": "analytics",
    "delivery": {"credential": "ingestion"}
  }
}
```

The query identity needs read access for exact verification. The delivery identity needs ingestion access to the
generated tables. Their profiles are explicit and independent. Schema deployment uses a separate identity.

Culprit obtains temporary storage locations, an ingestion queue and authorization evidence from the Kusto ingestion
service. It uploads each prepared batch to that temporary storage and submits its location to the queue. ADX then
downloads, batches and ingests it. This uses the established
[queued ingestion protocol](https://learn.microsoft.com/en-us/kusto/api/netfx/kusto-ingest-client-rest), rather than
the preview queued REST endpoint or synchronous inline ingestion. It requires no customer-provisioned staging
account, Event Grid subscription or Event Hub. The ingestion endpoint defaults to `https://ingest-CLUSTER.REGION.kusto.windows.net`;
set `delivery.transport` to `{"kind":"queued","endpoint":"https://ingest-ALIAS.REGION.kusto.windows.net"}` for an explicit endpoint.

Durable recovery storage remains a separate requirement. ADX consumes its temporary staging files; it does not read
the native recovery archive. With S3 recovery, queued ADX delivery requires no customer Azure Storage account.
Projection verification indexes are retained in the recovery namespace, independently of the selected ADX transport.

Service-issued SAS URLs and authorization evidence stay in memory. Their cache expires within five minutes and
earlier when storage credentials approach expiry; failed delivery invalidates it. Each client permits at most two
native deliveries concurrently. Upload and queue requests disable redirects and proxies, bound response bodies and
use service-issued Azure storage endpoints only. Caller cancellation retains the native worker, encoded file and
concurrency permit until the request settles. Batching stays enabled. Queue acceptance is only a hint: exact data and
publication readback still gate retirement, through the same lifecycle as Event Grid delivery.

ADX's default batching policy can delay each ingestion stage by five minutes. The service checks visibility every
minute. Ten seconds after the window ends, when even the slowest rows are usually there, it checks again and then every
ten seconds at first, so the completion record soon follows its rows. It allows six minutes before emitting a new
attempt, avoiding repeated uploads during normal batching. That deadline is persisted across restart. Data and the
completion record are separate stages, so this is a historical telemetry pipeline with several minutes of latency.
Qualify table batching policies and freshness requirements before using it for urgent activity alerts. See
[ADX batching policy](https://learn.microsoft.com/en-us/kusto/management/batching-policy).

To shorten the delay, [give every Culprit table a shorter window](operator-pack.md#optional-adx-queued-ingestion-batching)
in ADX, then tell the collector what it is:

```json
{"delivery": {"credential": "ingestion", "batching_window_seconds": 30}}
```

The setting accepts 10 to 1,800 seconds and changes nothing in ADX. With 30 seconds the service checks 30, 40, 50, 60
and 80 seconds after sending, and then every half a minute. A window above five minutes moves the next attempt to a
minute after it ends, and a shorter one leaves it at six minutes.

On `/metrics`, `culprit_collector_undelivered_ranges` counts the archived ranges that aren't in the warehouse. It stays
level while delivery keeps up, and grows for as long as it falls behind. `culprit_collector_delivery_pending_ranges`
counts those that delivery holds on this machine: 100,000 ranges or 256 MiB of manifests at most. In a very long outage
the others wait in the archive until there is room.

To keep the Event Grid route, configure its staging identity and container explicitly:

```json
{
  "delivery": {
    "credential": "staging",
    "transport": {
      "kind": "event-grid",
      "ready": {"account": "culpritstaging", "container": "ready", "prefix": "pilot/shard-0"}
    }
  }
}
```

This mode requires Blob Storage, an Event Grid subscription, Event Hubs and an ADX data connection. The staging
identity needs Blob access; ADX's ingestion identity needs access to the staging files and notifications. See
[Event Grid data connections](https://learn.microsoft.com/en-us/azure/data-explorer/ingest-data-event-grid-overview).
The generated `routes` describe the table mappings and ready-file filters for this optional mode. Both transports
use the same generated schema, recovery evidence, exact verification and publication records.

### ClickHouse deployment and durability

Apply the generated SQL explicitly to the configured database before starting delivery. Give the collector only
SELECT/INSERT access to the generated tables; use a separate deployment identity for DDL and preserve append-only
landing data. Ordinary collector startup
never provisions or mutates schema. The schema contains 17 analytical landing tables: 13 original telemetry
families, three derived diagnosis families and one collector connection-control family, plus one publication table.
Recovery-only diagnostic checkpoints have no analytical table. Landing tables sort by range, batch and ordinal for
bounded readback. A publication-table projection supports resource/time selection without duplicating every payload.

`--store clickhouse --replicated` emits `ReplicatedMergeTree` tables using server-configured replication paths/macros.
For that layout, configure a positive `target.write.insert_quorum` and a read/write endpoint with the required replica consistency.
Single-node tables use synchronous inserts and local fsync; that does not promise survival of node or disk loss.
An insert is answered when its rows can be read, so the service reads them back at once and the completion record follows
within a second or so. Rows that a replica lacks for a moment are looked for again 10, 20 and 40 seconds after sending.
Replica failover, distributed routing and cloud deployments need separate qualification. The owned native fixture
verifies single-node ClickHouse 26.8.36.3, not those deployment guarantees.

The adapter keeps at most two HTTP requests in flight. Queries have a 30-second execution limit, a 45-second transport
limit, two execution threads, 256 MiB memory/read-byte limits, one million read rows and a 16 MiB response cap. Receipt
pages also respect the shared projected-byte limit. Limit or partial-response failures retain local/recovery evidence;
a successful HTTP acknowledgement cannot retire it. These bounds may require smaller captures at high volume. Tune
capture/range sizes and warehouse capacity using measurements; do not replace exact readback with count-only checks.

Query the parameterized `Culprit<Table>Rows` views rather than raw landing tables. They admit published, complete,
unambiguous batches, collapse identical retries and select revisions by owner epoch, capture sequence and representation.
`Current` views additionally select fresh complete source heads, including successful-empty captures. Partial visibility
does not replace a complete head. Scope every view call by contract, recovery store, database and observation time;
ClickHouse datetime query parameters use UTC `YYYY-MM-DD HH:MM:SS[.nnnnnnnnn]` values. JSON facts are preserved as JSON
text; exact counters use decimal columns and timestamps retain nanoseconds. ADX's native presence columns and 100 ns
precision do not affect ClickHouse.

Run `python3 dev/smoke-clickhouse.py` for native delivery, restart/index reuse, exact values, revision/current-set
semantics and invalid-membership checks. It owns a pinned, resource-bounded loopback container and removes it on exit.
Kusto mappings/functions and Azure Blob conditional recovery have separate owned fixture gates. None of these
fixtures establish production source-load budgets or replace the final live ADX qualification.

The example includes activity, Query Store history, resource history, deadlock history and SQL Server point-observation
families. Each has its own cadence and budget. A family being scheduled does not establish source availability:
permissions, engine edition, enabled native features, retention and complete visibility still govern its coverage.
Unavailable and truncated sources must remain distinguishable from complete empty results.

Collection admits one native operation at a time per workspace. Give every database sharing a physical pool
the same `admission_group` and assign that group to one shard owner. Each database keeps its own checkpoints
and limits. Polls have protected deadlines. Short, successfully settled jobs can earn a shorter resource
cooldown, with a two-second floor. A rejected login, an inaccessible database, a missing grant, an
unsupported feature, a page that can't be used and a read that reaches its own limits leave a visible
gap. Once the source confirms that such a read stopped, the collector backs off that read alone, longer
after each failure. The polls of the other databases in the pool go on two seconds later, as after a good
read, and every other read waits for the measured cooldown. The same two seconds apply when the server hasn't
written its newest load samples yet, which is no failure. A failed statement or a table that changed during the
read can also come from a server in trouble. After a poll that ended this way, or that the collector couldn't
write to its own disk, the whole pool waits a minute. After any other read only the reads beside the polls wait
that long: a poll is short, and the first poll that ends this way too lets the whole pool wait. Any read that
may still run holds up the polls of the pool too.

A timeout or a refused or lost connection means that the database gave no answer. After two such reads in a row,
of which the first is a poll, the whole database rests for a minute, and after each further one twice as long, up
to 15 minutes. Then one of its reads tries, and the first answer ends the rest. A refusal is an answer too. The
other databases of its pool go on meanwhile. A database that SQL Server reports as unavailable (error 40613, for
example during a failover) rests in the same way, and its pool goes on too. While a database's polls are answered,
reads that run out of time back off one by one.

When a second database of the pool gives no answer before the first one has given one again, their server is probably
the reason, and the whole pool rests for a minute. Answers from other databases in between change nothing. Then the
collector asks one database, if possible one that hasn't been silent. When it answers, the pool goes on, and the silent
databases keep their own rests. Otherwise the pool rests for another minute. As long as two databases stay silent, each
later try of one of them costs the pool such a rest. `collect outbox status` names each pool that rests, since when, and
the two databases, and so does every incident whose follow-up waits for such a pool. A pool with only one database
rests for a minute after each poll without an answer.

Nothing is sent to a server that doesn't accept a connection, so there is nothing to wait for or to acknowledge. Culprit
closes the connection when it gives up, and the server can end the login. A server can still keep it for a while, for
example because a logon trigger of SQL Server hangs. So the collector tries one login at a time for all databases of the
server or pool, and as long as none is accepted, a database or its pool rests for a minute and then for two minutes after
each try. That makes about six logins in the first ten minutes, and nobody waits long for the first read once the server
is back. The rests of up to 15 minutes are only for a database that accepts the login and then doesn't answer. `/ready`
says since when nothing was read and when the collector last tried.

When the collector can prove a timeout or cancellation happened before dispatch, or when only the archive failed
and the database wasn't asked, it backs off the affected schedule and leaves existing pool timers unchanged. The same
holds for a read that it knows it can't make there, for example because the saved connection's engine has no such read. A
zero query count alone cannot establish that proof.

When the source refuses an investigation because the login lacks a right or because a setting is off, the collector
doesn't send that investigation to the same connection again for an hour. When the server doesn't support the
investigation or isn't one that it is approved for, the wait is 24 hours. Until then each incident records the reason
without asking the server.

After the wait the collector asks once more, also for an incident that is still going on. So a right that you grant, or a
setting that you switch on, shows its effect within about an hour, and you don't have to restart anything. This attempt
goes after every other question of the pool that is due. A restart of the collector or a changed connection ends the
wait at once. So does a restart of the server or a change of its role, unless a right is missing.

The collector's log names the investigation and the reason once. It says so again only when the reason or the connection
has changed, or when the investigation was answered in between. `culprit_collector_followup_refused_total` counts every attempt.
An investigation that is refused doesn't hold up the next question about the same incident. A failed login, a timeout or
a busy server doesn't start this wait.

Before most reads, the collector asks a SQL Server for its load. A read that finds the load too high ends there. That
isn't a failure of the read: it stays due and waits only for this load. The answer says what the server is short of and
whose load it is: of one database, of its elastic pool or of the server. Only the databases that share it wait.

- One poll a minute, usually for deadlocks, asks whether the load is lower again. It sends five short questions and
  stops at the answer. A load of one database is asked for by that database alone, and any other load once for the whole
  group.
- All other reads and investigations wait 60 seconds, and twice as long after each further refusal, up to 15 minutes.
  A refusal more than 15 minutes after the last wait ended counts as the first one again.
- Activity polls don't ask for the load. Neither do the read of the failures and the one of the state of the whole
  server. Activity polls go on every minute, and a good one ends no wait. On test servers of SQL Server 2017, 2019, 2022
  and 2025 with up to 1,000 sessions to show, one took up to 185 ms of CPU, and up to 362 ms the first time. The answer
  about a whole server took up to 1.1 seconds, on SQL Server 2025. No poll wrote to the log or reserved query memory.
  One of them read 24 pages from disk, and all others none. Polls go on while the disk is busy too, because they find
  whoever keeps it busy. So do the questions which page the requests wait for, who holds it and who writes to it, which
  read up to 94 pages from disk.
- A limit belongs to one resource: CPU, workers, data reads, writes to the log, memory grants or the memory of the
  server. It stops a read only if the read adds to that resource, and the wait that follows holds up only such reads.
  Every read uses CPU and memory of the server, so these two stop every read that asks for its load. What else a read
  uses was measured on a real server. One without approved numbers counts as using everything. Among them are the reads
  of the query history, of the replicas and of most of the catalog.
- The measurements come from a standalone server, most of them from SQL Server 2022. They include 300 sessions behind one
  lock. The limits are the same on every release. For the space of each task, the statements of an incident, and the
  memory and the work of one request, they are the most that SQL Server 2017, 2019, 2022 or 2025 needed.
  The first two reads after flushing the caches can load plans and system pages. The receipt records those separately
  from repeated reads. Admission uses the higher observed cost for both physical reads and log writes. In a
  forced cold replay, the participant SQL lookup needed up to 553 pages, the worker investigation up to 704
  and the full lock investigation up to 940, on SQL Server 2019. Each count includes the source and load checks.
  The collector uses those measurements before starting a read. It defers all three under storage pressure.
  Once a query starts, it can read more pages than the test recorded. These tests do not cover elastic pools.
- Both reads of the files of `system_health` were measured on SQL Server 2017, 2019, 2022 and 2025, also with thousands
  of failures at once and beside other work. A read of the failures took up to 600 ms of CPU, on 2019, and a read of the
  deadlocks up to 248 ms, on 2025. On an overloaded server, a statement of the failures took up to 735 ms, on 2019, and
  each read had its answer. If every read cost that much, the failures would need 0.2 percent of one processor with
  twelve reads an hour, and the deadlocks 0.4 percent with 60. Nobody has measured either on a Managed Instance, where
  both run.
- The read of the jobs of SQL Server Agent was measured on 2017 and 2025, on a server with 500 jobs and 100,000 records of
  their history at most. One read took up to 610 ms of CPU, on 2025. If every read cost that much, it would need 0.2
  percent of one processor. The first one after a start read up to 7,372 pages, on 2019, and wrote up to 3,590 bytes of
  log, so the read waits while the server is short of either. It reserves no query memory, so it doesn't wait behind
  others that do. Nobody has measured it on a Managed Instance, where it runs too.
- The read of the damaged pages was measured beside it, on a server that lists 1,000 of them at most. One read took up
  to 209 ms of CPU, on 2025, which is 0.023 percent of one processor with four reads an hour. The first one after a
  start read up to 815 pages and wrote up to 2,494 bytes of log. It reserves 1 MiB of query memory, so it waits behind
  others that need some. What it says can be 15 minutes old, because that is how often it runs.
- Four more regular reads were measured on 2017 and 2025, on servers with up to 10,000 tables. Nobody has measured them
  on Azure. A read of the operational state took up to 536 ms of CPU the first time and 431 ms later. On an overloaded
  server, where the collector doesn't ask, one of its statements took up to 2.2 seconds, on 2025. It read up to 5,271
  pages from disk the first time. After a start, the first read of a very large database can reach its limit of a second
  for one statement. Then the next one comes five minutes later. The read of the state of the whole server also goes out
  while the server is overloaded. One of its statements took up to 1.1 seconds there, on 2025, and one of five reads had
  no answer. A read of the settings took up to 270 ms the first time and 15 ms later. It reserves 5 MiB of query memory,
  on each release from 2017 to 2025, so it waits behind others that need some. A read of what cleans up old row versions
  took up to 96 ms, and one of the waits of a server up to 5 ms. These two write no log and reserve no query memory.
- Eleven reads of the catalog were measured in the same way, and three of them wait only for what they use. The one of all
  objects took up to 363 ms of CPU with 10,000 tables, read no page from disk, wrote no log and reserved no query memory.
  The reads of the missing indexes, triggers, check constraints and foreign keys were measured on SQL Server 2017, 2019,
  2022 and 2025, in parts of 500 tables: on a server with room, beside other work, and on an overloaded one. There the
  check of the load ends a read, but by then some of its statements have run. So these count too, and the script sent a
  read once more past the check. No statement of the missing indexes or the triggers failed. With room or beside other
  work they took up to 178 ms, and on an overloaded server up to 312 ms with 2,000 tables and 395 ms with 10,000. The
  missing indexes reserve at most 1.1 MB of query memory. The triggers reserve none and write no log. Nobody counted the
  workers of these two on 2017 with 10,000 tables and on 2019 with 2,000; everywhere else it was one.
- The other eight keep counting as using everything. On overloaded servers, one statement of the check constraints took
  557 ms on 2025, one of the columns 551 ms on 2022, and one of the statistics 823 ms on 2022 and 2.1 seconds on 2019. Two
  of five reads of the foreign keys ran into the limit of 4 seconds on 2017 with 10,000 tables. The read of the index
  operations stops at its limit from 2,000 tables on. The statements of the tables, indexes and partitions are new, and
  nobody has measured them on every release yet.
- The two event sessions of an Azure SQL database were measured in sessions of SQL Server 2022 and 2025, which keep their
  events in the same way, and never on Azure SQL Database. One read of `culprit_events` took up to 63 ms of CPU and 220 ms
  in all, and one of `culprit_deadlocks` up to 64 ms and 206 ms. Reading the events wrote no log. The question about the
  settings of `culprit_events` wrote up to 2,154 bytes and read up to 993 pages in five of 100 reads, probably because SQL
  Server renewed its statistics about them. Both reads count as using everything, so each of them waits for every shortage.
- A read that goes out in spite of a shortage doesn't end the wait of the others.
- The full lock investigation reserves no query memory. On a standalone server it runs while requests wait for memory
  grants, and also while SQL Server reports that its own physical memory is low. It still waits if the whole server or the
  address space of SQL Server is short of memory.
- One investigation goes out during the wait for a busy CPU: what the running requests have done so far. It reads
  counters that the server keeps in memory, and somebody has to say what keeps the CPU busy. On a test server that was 54
  to 99 percent busy it took up to 23 ms of CPU, and up to 192 ms the first time.
- A load that couldn't be measured stops every read that asks for it, whatever the read uses.
- Elapsed time alone tells us nothing about load. After high CPU or a missing measurement, a read without its own
  load check waits until another read finds room. The small CPU investigation below can still run when CPU is high.
- While an investigation waits, the collector schedules a read with a load check every minute, even if none is due.
  The default schedules include one for each subject. If you write your own, keep at least one such read enabled
  for each subject. Without a fresh measurement, the investigation keeps waiting.
- On a standalone server, pending I/O may involve data or log files. The collector treats both resources as busy.
  Azure SQL Database reports them separately. A busy log alone allows the participant SQL lookup while the full lock investigation waits.
- An incident whose question was stopped this way says what was measured, the value and Culprit's limit, or that nobody
  could measure the load. For some shortages of memory the server gives no number, but only reports that it has too little.
  Then the incident names that report. The question goes out again after a newer measurement that shows enough room.

The following investigations can run while a single limit is active. All other resource checks still apply.

| Short of | Azure SQL Database | A server of its own |
|---|---|---|
| CPU | `mssql.current-request-work` | `mssql.current-request-work` |
| Workers | `mssql.worker-starvation` | `mssql.worker-starvation` |
| Data reads | No question: a cold read can need disk pages | No question: a cold read can need disk pages |
| Writes to the log | `mssql.blocking-statements`, `mssql.hyperscale-log-components` | `mssql.current-request-work` |
| Memory grants | No limit | `mssql.focused-request-memory`, `mssql.blocking` |
| Memory of the server | No limit | No question: every read needs some of it |

When SQL Server compiles a query, it may refresh system statistics and write to the log. The full lock and
worker investigations have done so on a cold server. If a separate log limit is active, those investigations
wait. The collector keeps the wait and any verified participant SQL it has already captured.

Only a read that asked for the same load and was let through ends the wait, never an activity poll and never a load that
couldn't be measured. Then the overdue polls go first, one after the other, and the other reads follow. The first
deadlock read covers the time since the last one as far as its window reaches, and the next ones read the rest. A
restart neither shortens nor extends the waits.

No scheduled read waits for a busy server without an end. One that was put off until it is three of its own periods late
goes out although the load is still too high, so a failed job, for example, is found late and not never. The read keeps
all its limits and still measures the load first. On a server that never has room, a read of every five minutes runs
about every twenty minutes, and the deadlock poll of each minute about every four. A question about an incident isn't
sent that way, and a read that the server itself refuses goes on waiting. A restart of the collector neither starts the
three periods again nor counts the time in between.

After an hour of load, many reads are that late. Only one of a server or an elastic pool goes at a time, the latest
first, counted in its own periods. The next one waits until the server has rested, for fifty times the processor time of
the last one, but at least 2 and at most 60 seconds. In a simulated pool of 20 databases that are polled every five
minutes, no read waited longer than five of its periods.

A read keeps its turn for one round of the polls, so that a long one finds a place between them. A poll that only waits
for such a turn isn't due until then, and a read that finds no place in its round goes back in line. A server can also
refuse the reads that go past its load, and then one follows a minute. In a simulated hour in which a server with two
databases refused everything, a query history had its turn after 958 seconds at the latest, and a deadlock poll after
509. A server that is only busy is far from that.

SQL Server can also refuse a login or a statement because the database, or its elastic pool, is at its limit: errors
10928, 10929, 10936, 40501 and 49918 to 49920. That names no load, so the whole admission group waits, whatever its
reads use. If an activity poll was refused like that, the other activity polls of the group wait for the next try as
well, until one is answered. Error 40613 is about one database that isn't available, so it counts as an ordinary
failure.

SQL Server lets small, cheap statements take their memory from a queue of their own. A statement that asks for more, or
that the optimizer prices higher, waits in the other queue, together with the requests of a memory incident, and reaches
its time limit there. The questions about page waits look up their pages without asking for memory, and the questions
about blocking and automatic tuning keep to the queue for small statements, so they still get an answer then.

Inspect missed-work metrics and qualify the combined workload before adding targets or shortening periods. For a single
Azure SQL database the example targets 60 seconds between activity and deadlock polls. The same 60 seconds apply to
these polls on every engine that has them, except that ClickHouse is polled about every 100 seconds, because its longest
read may take a minute. The planner extends the periods when a pool or a collector has too much to do.
Activity analysis uses 30 seconds for blocking and 60 seconds for running requests. These thresholds do not filter the
saved baseline. Short requests can finish between polls.

When several reads could start, a due poll goes first. Then come incident investigations, because the wait they
look at may be over in two seconds. Then come the SQL and plans of the costliest queries, then late reads, and of those
the one that is late by the most of its own periods. Everything else comes last.
The first question about a new lock wait doesn't wait for the polls that are due, because a short wait is over before
they are. It starts right after the poll that found the wait, once the pool has rested, if every poll behind it still
starts within 75 seconds of its last one. Only one question does that until its database is polled again, and none
while the load of the server may still be too high. In simulated hours with polls every 60 seconds:

| Databases in the pool | Polls of 1 second: question after | Longest time between two polls | Polls of 2 seconds: question after | Longest time between two polls |
|---|---|---|---|---|
| 1 | 5 seconds | 61 seconds | 6 seconds | 62 seconds |
| 2 | 5 seconds | 65 seconds | 6 seconds | 66 seconds |
| 3 | 5 seconds | 65 seconds | 6 seconds | 66 seconds |

The very first question after a start of the collector can wait for the polls that are due, which was 22 seconds at most
in these hours.

Polls can take all the time there is, for example when the disk of the collector is slow. So an investigation with a
time limit of up to 30 seconds that has found no opening for 2 minutes goes before the polls once. Then each poll that
is due gets its turn before another one does that.
The analysis of what the reads brought, and the search for the investigations that it raises, use the same slot. They
are done in small pieces, one capture or one database at a time. A due poll goes before the next piece, and a piece
begins only if every poll behind it still starts in time. For this the collector uses the longest of the last eight
pieces of the same kind, and a quarter more. Polls and answers are analyzed first, and their investigations are searched
for at once. The analysis of any other capture also waits for an investigation that is ready. When the polls leave no
time at all, one piece is done every minute all the same. Whatever is left at a restart is done in the same way.
A server that is at its limit can refuse one investigation after the other for hours. So once a pool has refused one, a
read that the pool owes a turn, as described below, goes before the next investigation of that pool. A new investigation
then waits for one read and the rest after it, which is 75 seconds at most with reads of up to 15 seconds, and for the
polls that are due. This happens once for each refusal. In simulated hours in which a pool refused every investigation
but nothing else, query history and the other reads each had a turn at least every 11 minutes.
Except for polls and investigations, a read waits for an opening between the polls that is seven seconds longer than its
time limit. Once it has waited for half its period, or for 10 minutes, it is late and needs less: it starts where every
poll behind it still starts within one and a quarter of its period, which is 75 seconds for a poll of each minute. For
this the collector uses the longest time that the read took since the last start, and a quarter more. After a start it
begins with the time of the last complete read. Before the first one, the whole time limit counts. The costliest queries
of an hour use such a place at once.
A read that finds no such place within 10 minutes, or 2 for query history, starts anyway. Then each poll that is due gets
its turn before another read does that, so a poll waits for one such read at most.
When a pool has read no query history for 8 minutes and some is due, the read that has waited longest gets the next
place that leaves the polls in time. After 10 minutes, and once it has been due for 2, it goes before the polls. So its
turn comes after about ten minutes, plus the polls that are due. The other reads, such as tables, indexes or settings,
have the same promise with a clock of their own. A restart keeps these clocks and how late each read is. The time without
a collector doesn't count.
A long row of investigations doesn't take that turn away. Once it has come, the read goes before the next investigation
of any pool, and then an investigation goes before the next such read. If both would make the same poll late, the read
waits until that poll has had its turn.
Some views of a server keep their samples only for a while, for example an hour of resource usage for an Azure SQL
database and 40 minutes for an elastic pool. Once the oldest samples that nobody has read would be gone within two of its
periods, a read of them goes before everything but the polls and one first follow-up. The read that would lose samples
first is the first of them. This also holds after a restart, because the collector saves up to when it has read. It
changes only the order of the reads. What was lost during a longer outage hurries nobody and is recorded as a gap.
A read with a time limit of more than 30 seconds always waits for an opening, because it could cost several polls.
In simulated hours of five databases in three pools, with two polls of up to 2 seconds for each database, no poll
started more than 75 seconds after its last one beside reads of up to 29 seconds. Only the first such read after a start
made it 82. Polls of 4 seconds fill the whole minute, and one read of 29 seconds then makes a gap of 105 seconds.
Five databases in one pool whose polls take 500 ms of CPU each share one turn for query history every ten minutes. The
last of them can wait about 50 minutes for the first read of an hour.
If none comes, `culprit_collector_schedule_overdue` is 1 for its schedule. The example configuration limits every read
to 15 seconds.
A pool whose polls leave no opening keeps its polls, and gives up part of the rest after them and some hours of query
history. It takes two turns to read the counters of one hour of one database. The schedule is overdue then too.
As a rule of thumb, polls every 60 seconds leave time for four databases in a pool, even when each poll takes 200 ms of
CPU. The other reads then come within about twice their period, query history within about three times its own, and every
hour gets its SQL and plans. With five databases some hours miss a part of them. This comes from simulated days, with
read times from an elastic pool where they were measured and one second for every other read.
An investigation still waits for a read that is already running and for the rest its pool needs. Only the first question
about a lock wait that a poll has just found doesn't wait for all of it. A poll for which the server has no cached plan,
for example after a failover, asks for ten seconds of rest and more, and the lock wait can be over by then. The
question can start two seconds after the poll if the pool has allowance and the load permits it. The
remaining cooldown carries over to the next read. The
other reads of the pool start no earlier than otherwise. The next question of the pool waits for the whole rest.
Admission reserves the full execution and shutdown time and protects long-running jobs.
On a healthy pool, the next short background read waits for the largest charge from the previous read.
The charges are elapsed time, 100 ms per statement, one second per 8 MiB, and, where measured, one second
per 20 ms of CPU or 5,000 logical reads. This wait ranges from two to 60 seconds. Two investigations on
the same pool start at least 60 seconds apart, except for first follow-ups, as described below.

All the databases in one `admission_group` share one allowance. This also covers a poll, a first question
that ran before the previous cooldown ended, and a read that went to the server and failed. A local refusal
or a full outbox sends no work and costs nothing. Each second restores one second of allowance. A pool can
bring forward up to 60 seconds of work. Once a completed read takes it over that amount, even the next poll
waits until it recovers. The event names this delay `pool-allowance`. Waiting for a different restriction
pays down the same balance.

For the shared allowance, the collector takes the largest of the elapsed time, the statement charge and
the measured byte, CPU and logical read charges. It uses the rates above except that each 100 ms of CPU
costs one second across the pool. Ordinary cooldowns still use 20 ms. Each individual charge is capped at
60 seconds. The collector learns the cost when a read ends, so the last read can exceed the remaining
allowance. This controls the pace of subsequent reads. It cannot stop a database operation at an exact
number of physical pages. The statement, page-size and time limits and the checks for server pressure
continue to apply to every read.

Among equally urgent investigations the collector rotates through eligible pools and databases. Within
one database the newest lock wait comes first. The schedule journal keeps the pool's balance and its
position in the rotation through a restart. Adding databases shares that same allowance among more readers.
If the work exceeds it, intervals between polls can exceed 75 seconds. Check the recorded rest reason and
`culprit_collector_schedule_overdue` before assigning more databases to a pool.

For a SQL Server lock wait, the poll records who waited for whom, when it happened and the available
request and session identifiers. The collector saves this observation before it asks anything else. Who has
the lock can be asked only while somebody waits for it, so that question goes first. It checks locks and
object names, and it reads the SQL of the whole chain by the handles that the poll recorded, also that of
procedures. The server can still have these texts when the wait is over.

If that question has no answer, for example because the login lacks a right or because it took too long, a
smaller lookup follows. It asks only for client SQL that the recorded handles of the waiter and its chain
can still identify. If no participant has such a handle, the collector skips it. A question about the lock
that took too long comes up again after the lookup. While the server is too busy to be asked, both wait. A
request elsewhere in the same poll cannot stand in for a participant. A session number alone cannot identify
a request after it ends.

The collector saves any statements it can verify, even if other statements are missing. The lookup leaves
what the incident says about the lock as it was. If the lock question is asked again later, it keeps every
participant in the chain, skips a text only for the same recorded work and waits its turn behind due polls.
A timeout, a missing right or a disappeared request can leave the case incomplete. The original observation
still stands. Knowing who blocked a request does not by itself prove which statement acquired the lock.

The full cost of a lookup includes opening the session and verifying the source and current load.
Under storage pressure the collector holds both follow-ups, even if the statement query alone would
be cheap. A later successful check can let the investigation continue while the evidence is available.

For a long-running query the collector first asks what the query is doing. A SQL Server request that waits for its own
workers is first asked what they wait for, as described under `page-task-holders`; the general question comes next and
is still a first follow-up. On a PostgreSQL standby the collector first asks what holds up recovery, because the server
cancels a query that does, by default after 30 seconds (`max_standby_streaming_delay`). The general question follows at
least 60 seconds later. If the server has cancelled the query by then, that answer is missing.
When a SQL Server request waits for a worker, the collector checks the load before asking which requests
hold the workers. Worker scarcity alone still allows that single-worker read. If another limit such as
memory pressure rules it out, the collector keeps the wait and skips the census. A separate question asks
what the waiting requests ran, which SQL Server may still know after the wait ends.

When SQL Server still has the plan of the running statement, the collector then asks which operators of it are at work,
and keeps the plan with the answer. A statement whose first run hasn't ended gets this question too. SQL Server adds a
plan to `sys.dm_exec_query_stats` only when a run ends, so the answer says that there is no average to compare its numbers
with. The question about the plan's table-valued inputs still needs a finished run.

`mssql.current-request-work` and `mssql.current-execution-profile` ask for the finished runs last, because that view can take
seconds on a server with many cached plans. If the server refuses it or it runs out of time, the incident still has the
statement, its plan and its operators, and says why the finished runs are missing. `mssql.statement-definitions` asks for them
first, in a statement of their own, and then for the texts and plans, so a slow view costs those nothing either.

Sessions that run the same statement with the same plan share one answer about it, and each of their incidents says which
session was read. A request that began after that read, or that has another plan, gets a read of its own.

A wait can be over in seconds, and a plan can only be read while its statement runs. So after each activity poll the
collector plans the follow-ups of that database at once: first the newest wait, then the request that has run longest,
because that one is the most likely to be there still. A statement that had an answer in the last 10 minutes goes behind
the others. A follow-up about a request that a poll saw is a first one until its incident has an answer, and the question
about the plan of a running statement is one too. A first follow-up waits only for the measured rest of its pool, and for
15 seconds after the last follow-up of the same kind in its database. While a load of the server is too high, it waits
like every other one, until a read has measured that load as low enough.

With an activity and a deadlock poll every 60 seconds in each of three databases, a first follow-up can start up
to 17 seconds after the poll, because other polls that are due at the same moment go first. No other read may run past
its start, with three exceptions. One that has waited 8 minutes for its turn, or that is late, may hold it up for 15
seconds at most. After its pool has refused a follow-up, one read can go first, as described above. So can a read whose
pool has waited ten minutes. A first follow-up that was refused because the server is at its limit stays a first one. A repeated one waits 60 seconds. When a complete
poll shows that the request has ended, its open question is closed as gone and nothing is read for it. A page, query
memory, compiling, a worker or the log rate is different, because many requests can wait for it one after the other, and
one poll easily misses such a wait. So the question stays open until nobody was seen to wait for 15 minutes, and it can
be asked about any request that waits.

The first follow-up about a lock wait also goes before the polls that are due, because the statement that took the lock
can be gone in seconds. It does that once after each activity poll of its database, and only if every poll still starts
within one and a quarter of its period. After a refusal it waits its turn again until a read has measured that the load
is low enough, so that a deadlock poll always gets through in between. For the time that is left the collector uses the
longest time that such a follow-up took since the last start, and a quarter more. Until it has asked one, the whole time
limit counts, and the polls can go first. In simulated hours with up to three databases in a pool it started within 10
seconds of its poll.

On SQL Server this follow-up also lists the locks of the server, and SQL Server needs longer for that the more locks it
holds. One incident asks for that list three times at most, and each of these statements has a time limit of one second.
When the limit is over, the collector waits a quarter of a second for the answer and then tells SQL Server to stop. So a
list costs at most that time and what SQL Server needs to stop. The first statement asks which statement took the lock. The
other two look at the queue behind a schema lock, which Culprit only does on SQL Server 2022 Enterprise, and the last one is
left out if the one before it ran out of time. An incident whose list ran out of time says so and what is missing because of
it, and doesn't ask for it again. Only if the whole follow-up fails, for example because the connection is lost, is it asked
again, after a minute at the earliest and only while the request still waits.

All reads of a collector share one slot, so its polls also decide whether a follow-up fits. A follow-up of 15 seconds
needs a gap of 24 seconds: 5 to start, 15 to read, 2 to stop and 2 of rest before the next poll. With 3 seconds for a
poll and 2 of rest after it, there is room for about 7 polls a minute or 55 in five minutes. A database with an
activity and a deadlock poll counts twice, so one collector can follow incidents in about 3 databases at 60 seconds
and in about 27 at five minutes. Beyond that, an incident says that there is no gap between the polls that is long
enough. Poll less often, or give whole pools to another shard.

After startup, a short job still waiting for its first attempt gets priority once it is half a period
overdue. The same rule helps Query Store discovery and counter reads compete with plan downloads.
This only orders eligible work. Every job must still fit before the next protected poll, except for a late one as
described above. Every job also respects its saved retry and pool delays.

A longer investigation must fit before every protected deadline, including the resource cooldown.
Settings and structural catalog refreshes may yield for at most half their configured period, capped at
five minutes. A restart preserves the original grace period and what each unfinished Query Store interval reads next.

The existing schedule journal persists due times, retry and pressure counters, fairness and resource/family cooldowns,
including each catalog's protected deadline. A read first prepares what can take long: its evidence, its place in the
outbox and its files. Then it asks for its admission. The collector checks once more that the connection, its scope and
the permission for the read are the same, and saves the admission before anything is sent. From then on the read has
five seconds to start. The collector's own disk doesn't use them up: after each write that has to be safe before the
first statement, it checks everything again and the five seconds begin again. So a slow disk makes a read late and never
stops it. These writes don't count in the time limit of the read either. If the credentials aren't there in that time,
or an earlier read of the connection hasn't ended, nothing is sent, and what was prepared is given back. The schedule
ends with `admission-expired`, which isn't a timeout of the database, so its pool doesn't rest. The read gets its next
turn at once. If it starts late again, it waits for a minute, and then twice as long each time, up to 15 minutes and
never longer than its period. A read with a period of more than 15 minutes, for example a catalog every six hours,
doesn't lose its whole period to one failure that may pass: a timeout, a failed statement, a lost connection or a table
that changed during the read. Once the source confirms that the read stopped, the collector tries it again after 15
minutes, then after 30, and so on until the wait is as long as the period. Up to a tenth is added to each wait, so that
reads that failed together don't come back together. A pool gets one such retry at a time, with five minutes between two
of them, and none while its last answer was that it is busy or while a read in it may still run. The waits and the
pool's turn survive a restart. A complete read goes back to its period. A refused or unsupported read, one that reached
its own limits, one that was cancelled before its start and one that a busy server put off keep their period.

After an interrupted turn, its conservative reservation is restored without crediting downtime and rebased
durably before another admission. Completed schedules can credit valid elapsed wall time; a backward clock never
shortens their saved delays. Missing/corrupt scheduler rows and stale writers stop admission. This protects
restart behavior; it does not replace the existing native shutdown fence or implement automatic signal escalation.

#### How much later a slow disk makes an investigation

These times come from a test with two databases in two pools and a simulated clock. The first column says how much longer
the disk takes, either for each piece of work or only for each write that has to be safe. The second one says how long
after its poll the first question about an incident starts. The last one is the longest time between two polls of the
other pool, which are due every 60 seconds.

| The disk takes longer by | The first question starts after | The other pool's polls come at most |
|---|---|---|
| nothing | 2 s | 60 s apart |
| 100 ms for each piece | 7 s | 62 s apart |
| 300 ms for each piece | 21 s | 66 s apart |
| 500 ms for each piece | 42 s | 71 s apart |
| 700 ms for each piece | 123 s | 80 s apart |
| 1 s for each safe write | 37 s | 72 s apart |
| 2 s for each safe write | 236 s | 100 s apart |
| 5 s for each safe write | 885 s | 250 s apart |
| 150 ms for each piece, with a large read | not tested | 72 s apart, once up to 90 s |

Five seconds for each write is a broken disk, not a slow one. The question still starts. A wait that has ended by then
leaves only what its polls saw.

The last row comes from five databases in three pools. One of them has a read of 17 seconds. Before a read has completed
once, nobody knows how long it takes, so it counts with its whole time limit. If it finds no place between the polls for
that, it starts in the middle of them, and those behind it come late once.

### Captures that reach their limit of rows or bytes

On PostgreSQL, YugabyteDB, MySQL and MariaDB, a capture of settings, counters or a catalog keeps as many rows as
`max_snapshot_rows` allows, 500 by default. If the server has more, the capture still ends in good order. The source that
had more is incomplete and says that only its first rows were read. Catalogs come in the order of their IDs or names. The
counters of waits, files and tables on MySQL and the SQL texts of PostgreSQL's statements start with the most expensive
ones. So two captures have the same part as far as possible.

A capture can have several sources. A long one leaves room for the others, and what they don't need goes back to it. If one
PostgreSQL statement reads several sources, all of them are incomplete, because the rows that it left out can belong to any
of them.

An incomplete source never shows that an object doesn't exist, was dropped or has started to count again. Captures are only
compared with each other if both are complete.

The same holds for `total_bytes`, the size of the file with 1 KB around each row. A row that is too large for a page ends
its source. Three cases still fail as a whole: a capture without room for even one row, one that needs more than
`max_pages`, and a single statement whose answer is larger than `total_bytes`, because the reader stops it on the way. A
capture of a SQLite file fails at its row limit too.

The reads of tables and indexes of PostgreSQL, YugabyteDB, MySQL and MariaDB run by themselves every six hours. An index is
one row, with its columns in their order. YugabyteDB takes up to 10,000 rows in one second. It has to put its whole list
together before the first row comes, which took up to 0.5 seconds for 2,000 tables with 6,000 indexes. If it needs more than
the second, the read fails at its limit.

No check judges a part of a catalog, so each check that needs this one reports that it had no evidence, and why: the
read, its limit and the number of rows. The same holds for a catalog of SQL Server that was read only in part.

### Many tables on PostgreSQL, MySQL and MariaDB

Up to 500 tables, one statement lists them all. With 20,000 tables, one statement took up to 11 seconds on MariaDB, which
opens each table to list it, and up to 4.5 seconds on PostgreSQL. A database with more than 500 tables is therefore read in
parts:

- **What it does.** The read asks for the names of the tables, then for the rows of 500 tables at a time. After each part it
  rests for as long as the part took. Each statement may take one second, and the whole read 15 seconds with its pauses.
  Meanwhile, the other reads of this collector wait. A list has at most 100,000 rows. PostgreSQL looks no further table or
  index up after 0.6 seconds, so a statement that takes too long still gives a part.
- **Tables that change meanwhile.** At the end, the read asks once more which tables there are. New ones are read then. The
  rows of a table that was dropped stay in the file, but nobody judges them, so no advice names a table that is gone. If more
  than one table in 100 came or went, and more than 10, the parts don't make one list. The source says so, no check uses it,
  and the next read tries again.
- **Tables that get another name meanwhile.** A row says what was true when it was read, so PostgreSQL's list keeps the old
  name until the next read. If two tables swap their names and one was read before that and the other after it, both rows
  have the same name. Then nothing is said about these two, and the result says that somebody changed tables. MySQL and
  MariaDB have only the name, so the table is read again under the new one.
- **Temporary tables** of PostgreSQL aren't in the list, because each belongs to one session.
- **Large lists come once a day.** If a list had more than 10,000 rows, or if it ended before its last table, its next read
  comes a day later and not after six hours.
- **A list that wasn't finished** says how many tables it reached, of how many, and which limit ended it. No check judges it.
  `/ready` names it with the reason `list-too-long`.

What one such list costs, as the median and the slowest of three runs. Each table had a primary key and two other indexes. The
server had two processors, and the computer was busy with other work:

| Tables | Server | Processor time, tables | Whole read, tables | Processor time, indexes | Whole read, indexes |
|---|---|---|---|---|---|
| 2,000 | MySQL 8.0 and 8.4 | 0.1 s | 0.3 s, at most 0.7 s | 0.1 s | 0.3 s, at most 0.4 s |
| 2,000 | MariaDB 10.6, 10.11 and 11.8 | 0.1 to 0.3 s, at most 1 s | 0.2 to 0.4 s, at most 2.4 s | 0.1 to 0.2 s, at most 0.5 s | 0.3 to 0.7 s, at most 1.6 s |
| 5,000 | MySQL 8.0 and 8.4 | 0.3 s | 0.8 to 0.9 s, at most 1.1 s | 0.4 s, at most 0.6 s | 1.1 to 1.3 s, at most 1.9 s |
| 5,000 | MariaDB 10.6, 10.11 and 11.8 | 0.7 to 0.9 s, at most 1.2 s | 1.8 to 2.3 s, at most 2.7 s | 0.5 to 0.7 s, at most 0.9 s | 1.5 to 1.9 s, at most 2.2 s |
| 20,000 | MySQL 8.4 | 1.2 s, at most 1.4 s | 3.2 s, at most 3.6 s | 1.3 s, at most 1.4 s | 3.8 s, at most 4.0 s |
| 20,000 | MySQL 8.0 | 1.9 s, at most 2.1 s | 5.6 s, at most 5.7 s | 2.9 s, at most 3.7 s | 9.6 s, at most 12.6 s |
| 20,000 | MariaDB 10.11 | 3.9 s, at most 4.4 s | 8.4 s, at most 8.6 s | 2.7 s, at most 2.9 s | 6.0 s, at most 6.3 s |
| 20,000 | MariaDB 10.6 and 11.8 | 8.0 to 8.9 s, at most 10.4 s | 18 to 20 s, at most 25 s | 3.9 s, at most 4.2 s | 9.2 to 9.5 s, at most 9.6 s |

These runs had no limit for the whole read. With the 15 seconds, and with the computer several times as busy, MariaDB 11.8
still read all 20,000 tables in each of ten lists, in 6 to 9 seconds. MariaDB 10.6 reached the last table in only two of ten
lists. The others ended after 12,250 to 19,500 tables. So expect that a slow MariaDB 10.6 with more than about 12,000 tables
gets no advice about its tables and indexes.

A configuration of your own that sets `max_snapshot_rows` to 10,000 keeps that limit. The shipped one allows 100,000.

### Many tables on SQL Server

SQL Server's tables, indexes, columns, statistics, foreign keys, check constraints, triggers, objects and partition
boundaries are nine lists, and each is read in the same way: which tables there are, their rows in parts with a rest after
each, and once more which tables there are. The limits are the same too: one second for a statement, 15 seconds for the
whole list and 100,000 rows. Large lists come once a day. A table that gets another name meanwhile is treated as on
PostgreSQL. Three things differ:

- **It begins with little.** SQL Server ends the connection if a statement runs into its second, and the whole list is lost
  with it. So the first statements ask which tables there are, 1,000 at a time, and then for the rows of 50. After a quick
  answer, the next statement asks for up to four times as many, but for no more than 200 tables. After a statement that took
  more than half a second, it asks for half as many. Only a database with more than 20,000 tables gets larger parts.
- **It looks at the load each time.** If the server has become too busy before the next statement, the read gives up and
  tries again later.
- **Some lists have more than tables.** The lists of indexes and triggers have views too, and the list of objects also has
  procedures, functions and triggers. All of them count when the list says how many it reached.

The operation counters of indexes come in no order, so they are read with one statement and up to 10,000 rows. If there are
more, no check uses them.

### SQL Server Query Store in Standard mode

The collector discovers closed intervals separately from activity. It looks at the last two hours and reads the
latest closed interval first. Retention and Query Store capture policy limit what the database exposes. The
collector does not change either setting.

If the collector or its database was away for longer, the intervals that closed meanwhile follow as soon as the
last two hours are read, the oldest one first. They make way again for every new hour. The collector goes back 24
hours at most. Each of these intervals can use the database for up to 12 minutes, so a full day takes less than five
hours of reading beside the current work. Whatever is older becomes a recorded gap, which
`culprit collect gaps` lists. Before the first start nothing was missed, so the first read covers two hours.

Between two intervals there can be a time for which Query Store has none. Because the collector itself sends queries, that
rarely happens in a database that it watches. `culprit collect gaps` lists that time too. It says that the database didn't
record anything then only if Query Store was read-only at every look, from within 30 minutes of the start to within 30
minutes of the end. Otherwise it says that the reason isn't known. The interval may have been deleted, Query Store may have
been off, or no query may have run.

An interval that can't be read holds back no other one. After three failed tries it makes way, and the collector tries it
again later: first after five minutes, then after longer pauses of up to an hour. A busy or unreachable server, a refused
login, a full outbox and a stop of the collector don't count as tries. If it still fails after 24 hours, or if Query
Store deletes it in the meantime, `culprit collect gaps` lists that interval. An interval whose counters were already
read isn't listed, because only its latest counters or some query texts are missing.

In a schedule of your own, `lookback_seconds` can be longer than `reconcile_seconds`. A second lane then reads the
older intervals, oldest first, and it replaces the catch-up of 24 hours.

When lookback and reconciliation cover the same window and the total timeout is at most 30 seconds,
a committed batch can continue after 30 seconds. Separate current and backfill lanes share their
regular timer. A failed batch must wait for its full retry delay. That delay starts at one minute for the
costliest queries and at the regular period for the rest, and doubles with each further failure. A missed local
start preserves the batch size and the next pending definition.

1. Read the runtime and wait rows of the interval, and add up the parts in which SQL Server still keeps a row
   that it hasn't combined yet. Waits that can't be added up are left out: the capture says that they are
   `unavailable` and keeps its runtime counters. Verify each referenced query and plan in batches of at most
   250 IDs. The first capture can publish counters and definition identities while marking a missing body
   `not-collected`. The next step can resume after a restart.
2. Queue the union of the top 20 queries by total CPU, duration and logical reads, including every plan
   for each of those queries. Then fetch the remaining referenced definitions. Ordering does not filter
   the workload. A follow-up reads one bounded page of SQL or XML in up to three statements, each
   targeting 768 KiB. The collector checks pressure again between statements. A larger eligible value
   runs alone. The maximums are 256 KiB for SQL and 2 MiB for a plan.
3. Keep only redacted bodies in the local journal. A new observation must verify the database, native
   identity, permissions and exact revision before the collector reuses a body. A changed route or source
   cannot inherit another owner's cache. A cache miss leaves the execution counts intact. After a
   confirmed timeout the collector asks for the same bodies again in groups of at most 16, and for the
   bodies of a group that times out one by one. So a slow body holds back no other one. A body that
   doesn't arrive although it was asked for alone rests for an hour, then for twice as long each time, at
   most for a day. One that belongs to the costliest queries of an hour starts with 15 minutes. A changed
   text or plan is asked for at once. The rests survive a restart. Meanwhile the captures of its hours
   mark the body `not-in-time` and stay incomplete, and their counters aren't read again for it before
   the rest is over. They are read before each new try, and afterwards only if it brought something or
   the reason is a new one. When more than four bodies in a row don't arrive, the server is slow, not
   they, and the pass ends. The server isn't asked for any body for 15 minutes, then for 30, and then for
   an hour each time, until a body arrives. After the two short rests one of the waiting hours tries
   again. After a long rest the first capture that is due anyway does. The other hours wait until a body
   arrives, and their counters aren't read again before that. If no new hour closes, they try by
   themselves an hour after a long rest.
   Unconfirmed cancellation retains the source fence.
   The definition reader asks SQL Server for a SHA-256 digest of eligible plan XML. Each
   statement can hash at most 32 MiB. For plans above their share of that budget, the
   reader checks pressure and requests the headers again in smaller groups. It verifies
   permissions again and never requests XML in a counter query. Unchanged XML survives a
   recompile. Changed XML gets a new revision even if its length and plan shape stay the same.
4. Recheck the interval and publish the verified revision, first with the costliest queries and again
   with the rest. Every capture contains all counters of the interval, and a later one only adds
   definitions. Read the latest complete revision of a range before summing
   its counters. Later captures of that range are replacements. Recent intervals are eligible for a
   late-counter check 15 minutes after close. Unresolved definitions get another opportunity within
   the reconciliation window. For hourly intervals the collector stops starting definition batches
   five minutes before the next expected close. Once the following interval has closed, catch-up
   work gets up to 12 minutes per turn even when Query Store uses short intervals.
   A recompile can trigger one further pass within the original deadline.
5. Look for a new interval as soon as one of 30 minutes or more has closed, even if an older one still has
   definitions to read. After its costliest queries, the newest interval makes way for older ones that have
   not published theirs yet. An interval that leaves the reconciliation window unfinished keeps its
   counters, and its last capture marks every definition that is missing.

An interval of Query Store with more than 10,000 plans stays a gap, because one read of the counters takes no more than
that. It can also happen with fewer plans, if they need more than the 128 statements of one read. The collector tries
such an interval three times, goes on with the others and tries it again after a pause, which grows from five minutes to
an hour. No statement opens an incident from that interval, neither a heavy one nor a failing one.

Query Store can remove a plan or a query while the collector reads an interval. The capture keeps its counters under
the IDs that they had and marks only that definition as missing.

The workload view separates application queries from internal and monitoring statements. For each
query and plan it weights average logical reads by the execution count of each fragment. Physical
reads are available at query level. Missing values or incompatible units leave a gap in that total.
SQL Server reports these reads in 8 KiB pages. Remote page-server reads remain a separate measure.

For Top SQL, request the `query-history` window view. The archive limits discovery to query
history, verifies the original source and native time bounds, then skips superseded revisions before
loading their rows. Only an unambiguous later receipt from the same outbox and qualified interval
can replace an earlier one. The reply retains the superseded receipts. A range crossing a native
boundary includes the whole interval and reports the extra coverage.

Each section maps measured variant IDs to exact plan records in `plan_references` when a definition
is available. A large window can omit the inline parsed trees to stay within the 16 MiB response limit.
Open a selected plan with the archive artifact reader using the same resource and its single reference.
This needs no access to the monitored database. If the warehouse holds only a preview, an explicit
recovery read still requires the retained object and permission to read it.

The default 32 MiB input budget covers the whole request. For each read, the archive charges the
larger of the response size and the size of the expanded compressed definitions. Opening more
intervals does not renew the allowance. Narrow the window if it still exceeds the budget after
revision selection.

The 60-second poll target is independent of Query Store. Body batches yield to other databases and
incident deadlines. Use the actual coverage, statement costs and lag to size a pool. An empty set of
retained deadlock graphs cannot prove that no deadlock occurred.

## Database and shared subjects

A saved connection is a route. Each capture separately selects the database or an exact native shared resource.
`collect once` defaults to the connection's database. Discover supported shared resources through bounded metadata
reads, then save the selected entry's `identity` object as a JSON file:

```sh
culprit collect resources shop-staging --kind pool --json > resources.json
jq -e '.[0].identity' resources.json > pool.json
culprit collect once shop-staging --resource ./pool.json --collection resource-history \
  --from 2026-11-13T10:00:00Z --until 2026-11-13T10:05:00Z --output ./pool-capture --json
```

Choose recent completed bounds within the source's actual retained range. No discovered resource means there is
no eligible resource through that route; a permission failure remains an error. The identity file is bounded to
64 KiB, must contain the complete returned identity, and never substitutes a connection alias for native identity.
The adapter verifies the requested resource before reading its statistics. Unsupported kinds or collections are
rejected; they never fall back to collecting the member database.

A native sample can arrive after its timestamp. `source-not-ready` keeps the exact requested window pending until
the source has closed it; it neither advances the checkpoint nor records a retention gap. Only a proven missing
lower history bound permits a native-retention gap. Waiting does not count as a completed capture.

A schedule can skip older history at its backfill limit and then find that the database has expired the
requested window. The collection event reports everything that the read gave up as one range. The journal saves both
gaps with their separate reasons and the new checkpoint in one transaction. If a write fails, the scheduler retries
the original window after restart.

List the saved gaps, also while the collector runs:

```sh
culprit collect gaps --state STATE_DIRECTORY
```

`STATE_DIRECTORY` is the `--state` directory of `collect fleet`, and the `fleet` folder in the configured `state`
directory of the service. Each line names the connection, the schedule, the time and why nobody read it. `--json` adds
the record's ID, target and capture. `--after` goes on behind the cursor of the page before. The warehouse doesn't
have these records.

When part of a resource history has expired, the gap covers only what no read has collected: from the end of the last
read to where the database says that its history begins. A first read has no earlier one, so its gap starts with its own
window. An expiry isn't a failure and doesn't lengthen the wait. The schedule reads what survives soon after:

The collector adds up, hour by hour, how many seconds each limit of a database, an elastic pool or a managed instance
was tight (80%) or reached (95%). `tier-limit` judges the last two hours of that, with the capture that it's published
for. It needs at least 30 measured minutes, with at least 80% of the time between the first and the last of them
measured. Until then its state says so. When the size of the database or the pool changes, the count starts over.

- A full history keeps losing its oldest samples, so that read starts later by the time that has passed, plus 30
  seconds. The gap includes them, because no read collects them.
- A history that began anew, for example after a failover, loses nothing yet. That read starts exactly where it begins.
- A second expiry in a row waits for the schedule's next turn.

The schedule only stays ahead if the history is longer than its period plus one minute, because a read leaves out the
last minute. With a shorter history, every other read finds that part of its window has expired. Shorten the period then.

A deadlock history can lose events in two ways, and both are recorded as a gap. If nothing is left of a window, all of it
counts as lost. If later deadlocks are left, they are delivered, and the gap ends where they begin.

`system_health` hands over a deadlock up to two minutes late. So each window covers the last three minutes once more, and
the poll goes on from its last position in the file. A deadlock that was delivered before is left out, also when the
server has started again or the file is gone. If a storm has more deadlocks than a poll has time or room for, the newest
ones come first and the next polls get the others. Until then each answer says since when some are missing.

The collector's windows end ten seconds ago, and a deadlock has the time of the server. If the server's clock is so far
behind that the end is still to come there, the window ends ten seconds ago on the server's clock. So its deadlocks come at
once, too. If you ask with `culprit collect`, a window can end right now. If a server's clock is ahead, SQL Server's
deadlocks also come at once. MySQL and MariaDB only keep the latest one, and there it comes when the collector's clock has
got to its time, unless a newer one has replaced it by then.

Each deadlock is an incident of its own. The collector also keeps the times of the last day, so that one finding can say
how often the same deadlock came back in 24 hours. Two are the same if they have the same pattern and the same tables. The
finding begins with the third one and links the newest 20 incidents. If the server and the collector both recorded a
deadlock, it counts once. Where a deadlock opens no incident, the finding tells it the first time. A read that is missing
can hide some, so the number is said as "at least".

| Native route | Discovery | Capture | Meaning and limits |
|---|---|---|---|
| Azure SQL elastic pool, through a writable member database | `--kind pool` | `--resource pool.json --collection resource-history` | Pool demand/storage with explicitly broader instance context; no fabricated replica identity or fixed sampling period |
| Azure SQL Managed Instance | `--kind instance` | `--resource instance.json --collection resource-history --from … --until …` | Native service-tier CPU mean, interval I/O totals, storage and configuration; at most two hours and 512 retained rows. Publication freshness remains unproven; bounded partial prefixes do not advance the history checkpoint. |
| Azure SQL elastic pool or Managed Instance | `--kind pool` or `--kind instance` | `--resource resource.json --collection memory-failures` | Retained native OOM observations with verified shared identity; incomplete history, offset-free event times and no query owner |
| SQL Server or Managed Instance, through an existing database connection | `--kind instance` | `--resource instance.json --collection operational` | Memory, schedulers, performance/topology, compiler admission and tempdb context tied to the verified native instance |
| SQL Server or Managed Instance, through an existing database connection | `--kind instance` | `--resource instance.json --collection wait-counters` | Shared native waits with instance/process and held-connection checks; at most eight queries including setup, without a fabricated reset or selected-database charge |
| SQL Server 2017+ or Managed Instance, through an existing database connection | `--kind instance` | `--resource instance.json --collection deadlock-history --from … --until …` | Existing filesystem `system_health` target, by its name alone or its full path (Blob URLs unavailable); shared incidents with incomplete retention, without current-database counts |
| PostgreSQL instance, through a TCP database connection | `--kind instance` | `--resource instance.json --collection operational` | Shared archive, writer, WAL, I/O, checkpointer, available statistics-eviction counters and main shared-memory allocations; database counters stay on database captures |

The `mssql.system-health-deadlocks` investigation recipe uses the same read-only, nonflushing configured-file reader as scans. A new server stores only the name of the file, and SQL Server looks for it in its own log folder. A missing or hidden file configuration, a relative path with a folder and a Blob URL stay unavailable, without a guessed directory or runtime-target/ring fallback. Shared incidents remain readable across emitter stop/restart without attributing them to the connection's current database. Persistent file configuration and the native instance/process are verified; emitter state does not identify historical occurrences. Event retention and selection limits remain incomplete; current capture witnesses cannot establish an older event's generation. A poll reads events for about a second, whatever the size of the files, and a poll without a new deadlock reads only the end of the newest one. See [SQL Server source availability](providers/mssql.md#live-activity-and-waits). Azure SQL Database keeps its separate [explicit database-scoped ring-buffer route](providers/mssql.md#azure-sql-deadlock-events).

Use the same discovery workflow for an instance, then capture its current state without historical bounds:

```sh
culprit collect resources shop-sqlserver --kind instance --json > resources.json
jq -e '.[0].identity' resources.json > instance.json
culprit collect once shop-sqlserver --resource ./instance.json --collection operational \
  --output ./instance-capture --json
```

SQL Server instance identities use native server/machine names in their observed network namespace; process identity
and startup ticks verify a capture, rather than becoming a fabricated permanent host ID. Azure SQL Database uses
the pool route for retained pool resource history. Explicit pool Operational captures reuse the current native
anchor, process, replica and member-roster proof for memory clerks, schedulers, performance counters, member file
I/O and shared tempdb data-file allocation. The tempdb point retains total/used bytes and user-object,
internal-object and version-store allocation; it does not attribute those pool totals to the selected database or
a query. A read-only pool replica has its own tempdb. This route charges at most 22 queries including setup, with
the existing one-second statement and eight-second total limits; stricter caller ceilings remain in force. It is
cost-unqualified. Missing permission, process, replica or roster evidence remains unavailable, not healthy empty.
Processor topology and compiler admission remain unavailable through this pool route. Database operational
captures exclude instance performance counters, processor topology, compiler gateways and shared tempdb capacity.
The shared resource is assigned once instead of reread for every database.

Selected-database Operational captures on SQL Server and Managed Instance reuse the scan's file/filegroup,
transaction-log, file-I/O, version-store and persistent-version-store readers. All five available families cost at
most 22 native queries including setup; stricter caller limits still apply. Their exact database and final native
owner are checked independently of shared-instance observations. Unsupported ADR/version layouts and unavailable
families keep their own coverage; a file-I/O point does not establish a counter reset or elapsed rate.

The Settings route also supports verified writable SQL Server 2016+ and Managed Instance database owners. Its four
native catalog families use at most 18 queries including setup. The shared Query Store projection retains 21 public
options, distinguishing configuration, actual state and storage measurements; absent versioned columns stay NULL,
not defaults. Each edition has its own admission checks. A local SQL Server 16 fixture cannot establish
production cost on Azure SQL Database, Managed Instance or Hyperscale.

Microsoft documents [pool-shared tempdb and cross-database DMV access](https://learn.microsoft.com/en-us/sql/relational-databases/databases/tempdb-database?view=azuresqldb-current#tempdb-in-azure-sql-database),
[separate resources for each pool read-only replica](https://learn.microsoft.com/en-us/azure/azure-sql/database/resource-limits-vcore-elastic-pools?view=azuresql#database-properties-for-pooled-databases)
and the [native file-space allocation columns and required pool permissions](https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-file-space-usage-transact-sql?view=sql-server-ver17#permissions).
These source semantics do not establish measured native cost or validate a live Azure deployment.

The SQL Server/Managed Instance operational point includes bounded native scheduler queues, process/system memory,
grant waiters, pending I/O and current I/O waits. Explicit scan shared-resource diagnostics use the same native
reader. `instance_resources` analysis preserves every population's retained, sampled and unknown counts; an
incomplete population cannot admit optional follow-up work. These are shared instantaneous observations, not
database CPU percentages, storage latency or proof of a particular query's cause. Health keeps the evidence folded
and informational. No additional native reads run in an ordinary scan without the shared-resource selection.

SQL Server/Managed Instance `jobs` captures and explicit scan failure diagnostics share one Agent metadata reader.
It reads job/step definitions, retained outcomes, current Agent activity and service/startup context, with at most
13 queries, one second per statement and five seconds overall. Azure SQL Database reports this source unavailable
without querying `msdb`. Commands, raw history messages, credentials and proxy configuration are omitted. Historical
step numbers and names remain historical; current definitions cannot identify the command used by an earlier run.
A login that may select from `sysjobs`, `sysjobsteps`, `sysjobhistory`, `sysjobactivity` and `syssessions` in `msdb`
sees the jobs of everybody and needs no role of SQL Server Agent.
Permission gaps, partial history and native local times remain explicit. This is metadata collection: Culprit does
not start jobs. For a target that is a whole server the collector reads them every five minutes by itself, and a run that
failed after all of its retries opens an incident.

`memory-failures` is a separate opt-in point observation; it takes no historical `--from`/`--until` bounds and is not
part of the general operational profile. Managed Instance supports the instance route; boxed SQL Server does not
support this native DMV. The pool route requires an eligible writable member and rechecks its physical route and
pool membership. Native event time has no established UTC offset and is never fabricated from capture time.
Before the events, the pool route asks once when the pool's process started. The rows and the incident belong to that
start. If SQL Server hides it from the login, the rows are kept and no incident opens. According to Microsoft's
documentation the view itself needs the server role `##MS_ServerPerformanceStateReader##` in a pool. Without that role
SQL Server refuses the read, and no event is stored.
Rows go through the existing `OperationalSamples` schema in both ADX and ClickHouse. Authenticated SDK readback
(`culprit_workspace::collected_resources::memory_failures`) reuses the scan's pure explanations and retains native
rows once, their source qualification and warehouse read gaps. It creates no database snapshot or query owner.
See [the SQL Server source limits](providers/mssql.md#retained-out-of-memory-observations) before scheduling it.

Azure pool history uses `sys.dm_elastic_pool_resource_stats`, whose documented retention is approximately
40 minutes. It is distinct from the 14-day `sys.elastic_pool_resource_stats` history in `master`. The native
source requires `VIEW SERVER STATE`; Culprit does not grant permissions. Pool identity comes from the logical
server and pool metadata, while the member's logical/physical database identities anchor capture verification.
Membership is rechecked before each page. A pool move or changed member storage prevents complete publication.
The source does not prove a pool incarnation, so continuity remains unverified. See Microsoft's
[pool-history reference](https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-elastic-pool-resource-stats-azure-sql-database?view=azuresqldb-current).

PostgreSQL uses its native system lineage and observed server address/port, independently of the connection's
database. This tuple is not a globally unique host identifier: physical replicas share lineage, and loopback or
overlapping networks can make endpoints ambiguous across deployments. Those topologies need separate identity
qualification before sharing an analytical namespace.
Discovery requires access to `pg_control_system()`; unavailable permissions or a Unix-socket connection without a
native network address cannot produce a guessed identity. The instance route reads `pg_stat_statements_info`
only when that route's database exposes the extension's view. Select an appropriate existing route when this
source is needed; Culprit never installs an extension or changes its settings. The hourly read of the statements
asks for the same counter itself. If the server removed statements since the read before, the coverage of that hour's
ranking says how often, because a statement can be missing there. PostgreSQL documents the
[control-data functions and server address](https://www.postgresql.org/docs/current/functions-info.html).

Fleet targets have a required stable `id`, a connection and an explicit `subject`. Database jobs use
`{"kind":"database"}`; shared jobs set `kind` to `shared` and `resource` to the complete returned identity.
A database target and a shared target may use the same connection, with independent schedules, checkpoints and
health. Assign the shared resource once in the complete inventory: duplicate native shared identities are rejected
even through different member aliases or shards. Keep related targets in the same `admission_group` and shard. That group enforces scheduling policy; it
does not establish native scope. Separate deployments still need coordinated assignments and state ownership.

### Shared allocation and scheduler facts

The explicit instance `operational` route includes these observations where supported and readable:

| Source | Preserved facts | Attribution limit |
|---|---|---|
| SQL Server memory clerks | Native type/name/memory-node groups, exact clerk counts, separate page/virtual/shared/locked memory dimensions in KiB, allocation-granularity bounds in bytes | Component allocations on the engine instance; no query owner or per-database charge |
| SQL Server schedulers | Scheduler/node/CPU identities, visible/hidden and online/idle state, worker-creation state, runnable tasks, workers, work queues, pending I/O and available CPU/delay counters | Shared scheduling context; a queue or counter alone does not identify the responsible statement |
| PostgreSQL 13+ shared allocations | Native allocation name/offset, size and padded size in bytes, scoped to the observed postmaster epoch | Main shared-memory segment only; excludes dynamic shared memory and private backend/query memory |

Allocation sizes and current queue depths are gauges. Native cumulative counters retain unknown reset evidence;
an unknown unit or internal counter meaning cannot establish a rate. NULL and absent columns remain unknown, and
an unavailable clerk view never becomes healthy zero memory. Host CPU metadata is separate from SQL-visible
schedulers and does not establish instance CPU entitlement or a database quota. The PostgreSQL instance capture declares restricted
allocation metadata as unavailable while preserving its readable sibling sources. Effective role privileges are
checked; a role membership without effective privileges does not establish access.

SQL Server 2022+ requires `VIEW SERVER PERFORMANCE STATE` for these native views; earlier SQL Server uses
`VIEW SERVER STATE`. Azure SQL requirements vary by service objective and pool. PostgreSQL allocation access
requires the relevant `pg_read_all_stats` privileges and access to its view/function. Culprit changes no permissions.
See the native [memory-clerk](https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-memory-clerks-transact-sql),
[scheduler](https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-schedulers-transact-sql) and
[shared-allocation](https://www.postgresql.org/docs/current/view-pg-shmem-allocations.html) references.

Read limits bound returned rows, bytes, queries and time. Grouping clerks or selecting scheduler metadata still
visits native engine metadata; a small result is not proof of low source cost. Load qualification is required
before production scheduling. Scans can request these observations with
`culprit scan CONNECTION --collect-shared-resources`; the option defaults off until that qualification. With it off, these new readers send
no SQL and record that shared collection was not requested. These facts do not create pressure warnings solely
from size or fullness.

### Current execution-memory requests

`culprit scan CONNECTION --collect-request-memory` opts into the SQL Server family's current memory-grant
observations. The default scan does not run this reader. The collector uses the same native platform discovery:
`culprit collect once CONNECTION --collection current-request-memory`. Boxed SQL Server retains its qualified
instance/process owner; Azure SQL requires a verified primary identity. Other providers report this profile as
unsupported rather than returning empty evidence.

Facts distinguish waiting requests from granted reservations, retain exact KiB and worker counters, and associate
a request only when native generations, request times and handles agree. Missing associations remain unassigned
facts with partial coverage. Current SQL is request context; it does not prove which statement acquired a grant or
which holder caused another request's wait. Resource Governor pool/semaphore IDs are native resource identities,
not Azure elastic-pool identities. Optional columns and native NULLs remain explicit.

The bounded probe has no sort, aggregate or plan retrieval. Its query chain uses loop joins and one execution
thread to avoid diagnostic hash grants, following Microsoft's
[memory-grant troubleshooting guidance](https://learn.microsoft.com/en-us/troubleshoot/sql/database-engine/performance/troubleshoot-memory-grant-issues).
SQL detail uses the existing guarded activity reader;
identity checks and confirmed shutdown precede accepting the result. Scan and collector limits are 200 rows,
nine queries (at most six on Azure), three seconds per statement and ten seconds overall. If more than 200 requests of
the database have or await query memory, two more queries follow. The first one lists up to 5,000 of them with a few
numbers and without a sort. The second one describes 200: the request in question and those named with it, the next in
each queue, and then those with the most memory. The report says how many there were. These limits do not prove
low server cost: qualify the source under representative load before scheduling it. Native application, login and host labels follow the
existing activity collection policy; SQL literals are redacted. A shared snapshot keeps the labels.

Every activity poll also records how much memory SQL Server has set aside for each request
(`sys.dm_exec_requests.granted_query_memory`). The incident of a request that waits for memory lists the others that had
some in the same poll, the ones with the most first. It needs no question and no further right, so it also works where the
login may not read the memory grants. It shows who held memory, and neither how much of it they used nor who was to
blame. A poll of one database doesn't see the requests of another one.

It also records what the open transaction of each session has written to the log so far, without the log of tempdb
(`sys.dm_tran_database_transactions.database_transaction_log_bytes_used`). If a request waits for the log rate, its
incident names those who used the rate up: they wait for it too, and their transactions have written at least 1 MB and at
least a tenth of what the transactions of all running requests have. If the server opened the transaction for one
statement, all of that log is from it. Otherwise an earlier statement can have written a part. Others with at least 1 MB
are listed too, the ones with the most first, and nothing is said against them. Sessions that commit after each small
change have no open transaction that shows what they wrote. Query Store has it for each query and hour.

The polls read no SQL, so this incident asks once for the text of what they run: first of those who used the rate up,
then of the others with the most log, and then of the ones who only wait, for up to twelve different statements. SQL
Server finds each text by the name that the poll recorded, so the statement may have ended by then, as long as the text
is still in the server's memory. This question doesn't look at the sessions again. On Azure SQL Database it isn't held
back while the log is at its limit either, because that is what the incident is about.

An incident about requests that wait for a worker (`THREADPOOL`) asks the same about up to twelve different statements of
those who waited in that poll. The question about the workers reads only the texts of those who are still there.

The question about a request that waits to compile a statement (`RESOURCE_SEMAPHORE_QUERY_COMPILE`) does the same for the
others who waited to compile in that poll. It reads their texts with the query that already read the one of the request
itself, so they cost no query more as long as that request still waits. If it has gone on, this is the only thing that
the question can still bring.

The question about a request that waits for query memory (`RESOURCE_SEMAPHORE`) names those who had the most of it in that
poll, and then the others who waited. Their texts come with the same query as the text of the request itself, also if
they have ended by then.

## Session and request census

SQL Server Activity retains selected-database user sessions, including idle and dormant rows, together with their
current requests and required blocker context. Such a poll asks twice. The first statement goes once through each view
and returns short lists of everybody. Culprit picks blockers, current requests and open transactions from them before
quiet sessions, and the second statement returns the details of those. Neither needs query memory, so a poll also gets
its answer while other queries wait for some. The question about who holds one request up asks the same way. It reads
the details of its chain first and none of idle connections that hold nobody up, so a full connection pool can't hide
the chain. If a session has ended or runs something else by the second statement, it stays in the poll with what the
first one saw. Its details are named as missing, and it never gets the SQL or the transaction of somebody else who has
its number by then. If it waits in a request that the poll doesn't show, because that began in between or works in
another database, the poll says that the chain can go on behind it. A truncated or permission-limited population stays
partial. Native client-library, client-reported process, TDS protocol and login/last-request clock facts remain session
context. Native times without a UTC offset remain explicit tokens. They are not reassigned a time zone or an execution
epoch.

Use `--analysis session-census` on an archived Activity range, or `analysis: "session_census"` with the existing MCP
`analyze_capture` tool and an explicitly installed local Outbox reader. Local analysis uses the same canonical
single-capture worker as retained blocking inputs; it does not query a database or fetch a latest capture. Live
renders the same informational view with raw entries and qualifications folded. JSON retains original source,
native clocks, row counts, exact counters and individual request relationships.

A session can have several MARS requests. Session totals are not added across those rows, and neither session nor
request counts are transport-connection counts. A request's native `connection_id` is retained only on that exact
request row. Quiet rows receive no SQL enrichment. Prior session batches remain separate from current-request
SQL; no query, lock owner, service identity or incident is inferred from a session ID or a client label. The
session-only progress endpoint is withheld when several current requests share its ID. Idle or dormant sessions
alone are not faults. A guarded Activity read still needs representative measurements to establish its
actual production cost.

## Activity baselines and diagnostic episodes

`activity` captures a bounded metadata baseline before optional SQL or blocker investigation. It retains ordinary
actors and short waits within the provider's declared population; blocked/running thresholds belong to later
episode analysis. The baseline uses the existing native projection and decoder without a SQL payload read or
YugabyteDB DocDB lock RPC. Native wait owners already present in the metadata remain attached to the original
activity row. An unavailable owner or statement stays unavailable.

From PostgreSQL 14 on, a poll also says for which lock a session waits and since when. It goes through the server's
locks for that only if somebody waits for one. If a wait has lasted a second, if at least five sessions wait, or if the
poll couldn't take every session, it asks the server once who blocks them. It asks for the session that has waited
longest for each lock, for at most 12 locks, because nobody can take or release a lock while the server looks. If the
question fails, the poll keeps its sessions and says that the blockers weren't read.

### When a trouble opens an incident

Every busy database has short waits, aborted runs and single errors. They stay in the captured rows, in the reports and
in the evidence of other incidents. They open no incident and ask no question until they reach a limit. An open incident
goes on below its limit. Everybody who waits for the same page, or for query memory, compiling, a worker or the log rate,
has one incident together. It names all of them, and it ends when no complete poll saw such a wait for 15 minutes.

| Trouble | Opens an incident |
|---|---|
| A wait for a lock, a page, storage, query memory, compiling, a worker or the log rate | One session has waited for a second, or two complete polls in a row see at least five sessions wait for the same thing. Where the server doesn't measure the wait, two polls have to see the same request in it |
| A client that doesn't read its result | Two polls in a row, at least 50 seconds apart, see the same request in this wait, and it did nothing in between: [no reads, no writes and hardly any CPU](#a-client-that-has-stopped-reading). Where the server doesn't count that for a request, a second. Where it doesn't measure the wait either, such as PostgreSQL, [the request has to take too long, too](#a-client-that-has-stopped-reading) |
| A request that runs for long | The value of the activity policy. Without one twice the [longest earlier run](#how-long-the-same-work-took-before), or 5 minutes if none is known. Never a backup, an index build or other maintenance alone |
| A deadlock, damaged data, a crash, no memory, no space, a replica that stopped | Each one |
| Aborted or failed runs of a query on ClickHouse | 5 in the window that was read, and 1 % of its runs |
| The same in SQL Server's Query Store | 5 in an hour and 1 % of its runs, and [twice as many as before](#a-statement-that-needs-much-more-than-usual) |
| An error in a server's log that says nothing alone, such as a client that gave up | 5 of the same error of the same statement within an hour, also if several reads bring them. The report lists the others with how often they happened |
| A counter of errors, conflicts or refused connections | 10 new ones between two reads |
| A statement that got slower | Twice the time of each run, and 6 minutes more in an hour for all of them |
| Temporary space that one request holds | 1 GB |
| What keeps old row versions from being removed | 30 minutes |
| Background work that the server tries again, such as a mutation | It still fails after 5 minutes |

ClickHouse counts the failed runs and all runs of a statement itself, over the 15 minutes that one read covers. On a
busy server the read covers [5 minutes or one](providers/clickhouse.md#limits-and-evidence), and the coverage says so. The
limits stay the same, so a failure that happens rarely can be missed there. The read
brings at most 128 of the failures as examples. It begins with one for each statement and error, those above the limit
first. If there are more than 128 of these, the coverage says how many were left out and how many of them are above the
limit too. No incident opens for those.

An error of an application, such as a duplicate key, opens no incident, because the log doesn't say how often the
statement ran. [Each kind of incident declares its limit](ARCHITECTURE.md#adding-an-incident), or why it counts even once.
The numbers that several kinds share are in `culprit_check_kit::incident_limit`.

### A client that has stopped reading

A request waits for its client while the client doesn't take the rows. Such a request can hold locks and memory for
hours, so a client that has stopped is worth an incident. One that reads a large result slowly isn't.

On SQL Server the time of the wait can't tell them apart. The server starts the wait (`ASYNC_NETWORK_IO`) again every two
seconds, also if the client takes nothing. On SQL Server 2022, half of all looks at a client that had stopped showed less
than a second. So did half of the looks at one that took 40 KB a second. What the request has done tells more:

| The client | Longest time without a read | CPU in a minute |
|---|---|---|
| Has stopped | All the time | 2 ms |
| Takes 40 KB a second | 43 s | 12 to 18 ms |
| Takes 100 KB a second | 19 s | 10 ms and more |

The server sends about 1.7 MB at once and then waits until the client has taken them. That is why the two polls have to
lie 50 seconds apart. Up to one millisecond of CPU in ten seconds counts as nothing, and one more for rounding. A client
that takes less than about 34 KB a second can look like one that has stopped.

PostgreSQL and YugabyteDB count nothing about a request while it runs, and they don't measure its wait. The same wait in
two polls proves nothing there, because every large result waits for its client now and then. So the incident opens once
the request [runs for too long](#how-long-the-same-work-took-before) and every poll since its first minute, at least three
of them, found it in this wait. The incident says so, and that the server doesn't tell whether the client took rows in
between. The request then has no second incident about its time. If one poll found it at work, only its time counts.

The wait says that the client is slower than the server. On PostgreSQL 14 and 18 and on YugabyteDB 2026.1, a client that
took the rows at full speed never showed it, with about 350 looks in 75 seconds:

| The client | Looks that found the request in this wait |
|---|---|
| Has stopped, or takes 40 KB a second | 100 % |
| Takes 10 MB a second | 94 to 99 % |
| Is a Python program that looks at each row | 94 to 96 % |
| Takes rows for two seconds, then does something else for five | 70 % |
| Takes the rows at full speed | None |

MySQL and MariaDB count the rows that a statement has sent while it still runs. For a client that has stopped, this number
stands still as soon as the buffers are full. In all six releases that were tried, that took at most 15 seconds, and for a
client that took one row a second the number grew in every look. So two polls that lie 50 seconds apart and show the same
number prove it.

By default the server doesn't let it come to that. It ends a statement whose client has taken nothing for
`net_write_timeout`, which is 60 seconds, and so before a second poll can see it. This incident therefore only opens for
sessions with a higher limit.

An application that hangs often leaves many requests behind, and that is one incident with one question. Requests belong
together if they have the same login and the same application. If a server doesn't name both, those that run the same
statement belong together. The incident says how many requests waited at once, for which application, and from which
hosts.
Many programs have the name that their driver gives them, such as `.Net SqlClient Data Provider`, so two services with the
same login can look like one. That is why the incident first lists one request of each host and of each statement.

Every application lets a request wait for a moment now and then. So the incident goes on only while the request that
showed it last still waits, or while another one of them has stopped too. It ends after 15 minutes without either.

If others wait for a lock of this session, or for memory while it is one of the eight requests that have the most, their
incident names it. It gets no second one of its own then, unless more requests of the same application have stopped. A
request that runs for long while its client only reads slowly opens the incident of a long request, which says that it was
waiting for its client.

A wait that starts and ends between samples can leave both activity captures quiet.

Before a new connection to SQL Server has a worker, it has no request, so no activity poll sees it wait. The regular read
of the server's queues counts these connections and says how long the longest has waited. They reach the same limits as
other waits, with two of these reads in a row, at most 15 minutes apart, instead of two polls. If no worker is free at
all, the collector's own read waits for one too and can run out of time.

### How long the same work took before

A request that has run for a minute is compared with earlier runs of the same work in the last 11 days. Twice the longest
of them is too long, and never less than a minute. As long as fewer than three hours with a run are known, they only raise
the limit of 5 minutes. A run far above all others can be a problem, so it isn't normal until another hour has one that
took about as long. So a job that takes a minute each hour and 40 minutes each night opens an incident in the first two
nights at most. The incident says what it was compared with, or that no earlier run is known.

All runs of the same work that take too long are one incident. It lists the last 32 of them with their session, their time
and when a poll last saw them, and counts the others. It's over after the polls have covered an hour without such a run. A
request that nobody can recognize has an incident of its own, which ends with the request.

Culprit asks its own records only, and once for each request. What they know depends on what the server measures:

- PostgreSQL, YugabyteDB, MySQL and MariaDB measure one statement. Culprit recognizes it by its query ID or digest.
- SQL Server measures the whole request. If that is one statement, Query Store has its longest run by the same hash. If it's
  a procedure that the client called, or a batch of several statements, only the polls know how long it takes: at least as
  long as they saw it run. A procedure that was dropped and created again is a new one.
- Inside a nested call, SQL Server names only the inner procedure or statement. Then Culprit compares the request with
  earlier ones of the same login and program that ran the same part and began in the same hour of the day, or in the one
  before or after. If it saw them in more than half of the hours of the day, all of them count. The same goes for a batch
  whose text changes each time, for example because of a date in it. Without a login or a program, 5 minutes apply.
- ClickHouse's requests aren't recognized yet, so 5 minutes apply.

A run that spent more than half of its time waiting for a lock doesn't become normal, and neither does a request that
pauses between its rounds. A job that runs less often than every 11 days counts as unknown each time.

Two jobs with the same login and program that run the same part at about the same time look like one. If the shorter one
hangs, its incident opens only after twice the time of the longer one. If it hangs because it waits for a lock, the wait
opens an incident of its own after a second.

Run `python3 -B dev/smoke-providers.py postgres-short-blocker` to replay this case on disposable PostgreSQL.
The fixture holds a native lock for 20 seconds, samples once at 10 seconds, and uses the focused reader to
identify the holder. It reopens the collector outbox after release and verifies the original captures and
diagnostic checkpoint. PostgreSQL's own lock-wait log independently supplies the elapsed time. This replay
uses an explicit sample and fixture-side log access. Standard collection cadence and production log ingestion
require separate qualification.

Run `python3 -B dev/smoke-providers.py postgres-activity-cost` for a paired sampling cost measurement on
disposable PostgreSQL 18 with Docker cgroup v2. Four pgbench clients issue read-only indexed lookups at a target
of 200 transactions per second. After warmup, four 25-second windows run in order with sampling off, on, on
and off. Each sampled window executes three real CLI Activity captures ten seconds apart with a separate
`pg_monitor` login. The workload client runs in its own container.

Each JSON result includes completed transactions and workload p95 latency, PostgreSQL container CPU and block
I/O, collector-role statement calls, execution time and block counters from `pg_stat_statements`, and the bytes
in each sealed capture. The CPU and I/O include all work in the database container over that window. Missing
device accounting is reported as null. This experiment measures baseline Activity reads on a warm fixture.
Focused follow-ups under contention and larger production workloads need separate measurements.

One arm64 run on PostgreSQL 18.6 with a two-CPU, 1 GiB database container produced the following results.
Each sampled window recorded 96 shared-buffer hits for the collector role and zero shared blocks read.

| Window | Activity captures | Workload transactions | Workload p95 | Database container CPU | Collector statements | Collector execution time |
|---|---:|---:|---:|---:|---:|---:|
| First control | 0 | 4,911 | 3.386 ms | 1.570 s | 0 | 0 ms |
| First sampled | 3 | 4,912 | 3.399 ms | 1.312 s | 39 | 2.080 ms |
| Second sampled | 3 | 4,911 | 3.342 ms | 1.331 s | 39 | 2.807 ms |
| Final control | 0 | 4,911 | 3.384 ms | 1.260 s | 0 | 0 ms |

Each description records native observation bounds, a point timestamp, population, measured scope, native row
count, retained row count and source coverage. Populations differ: PostgreSQL selects current-database client
backends; YugabyteDB selects local YSQL client backends and connection-manager workers; MySQL and MariaDB select
visible connections whose default database is the selected database; SQL Server selects active requests,
open-transaction context and blocker references under its native database predicate. These populations do not
include every system actor, parallel task or node. A connection's default database does not prove every statement
ran there. Open-transaction counts remain absent when the native source does not measure them.

MySQL and MariaDB keep `shop` and `Shop` apart, unless `lower_case_table_names` is 1 or 2. With 1 the server stores every name
in lower case, and Culprit finds the database however somebody writes it. The value 2 is only possible on a disk that ignores
case, like a Mac's. There the catalog keeps `Shop`, and Culprit also finds its sessions, locks and counters, which the server
lists as `shop`. The counters of a table are kept under the name of the catalog, and a table that can't be found there is left
out and named. MariaDB then counts a statement once for each way in which clients write the name of the database, so Culprit
says that it has no statement counters there. For a name with one of a few hundred rare letters, like `ẞ` or a Cherokee one,
the lists of such a server don't agree with each other, and Culprit says that it can't tell which rows belong to it. It says
the same on MariaDB, also with 1, if the disk ignores case and the name has one of 17 letters like `ƞ`: a client that writes
`Ƞ` reaches the same database, and its session is listed under that other name.

A row cap can retain a positive prefix with partial coverage. Hidden rows, missing source authority and unknown
generations cannot become a complete empty observation. A fully read, sealed capture can still declare partial
native coverage; successful persistence establishes retrieval, not database health or absence. A missing native
epoch remains absent and prevents absence-based episode resolution or a focused lookup. Before/after source checks qualify
the frozen point observation; they do not prove continuous identity or atomicity between those bounds.

Each source also declares its `SourcePartition`: its own target namespace or a native connected member and
generation. A read-only routing preference is not member identity. Qualified local members keep independent heads,
episodes and focused-work ownership; a restart cannot silently continue the previous generation. Unidentified local
points remain partial raw evidence and do not create durable episodes that could never be safely merged or resolved.
The poll's event then says which value the server didn't return, on which service tier, and which right shows it if the
login lacks one. Azure SQL Database gives a replica ID only on Hyperscale. For Basic, Standard, Premium, General Purpose and Business
Critical, the member is the database with its role (`READ_WRITE` or `READ_ONLY`), and the process start is part of the
generation. Any other tier without a replica ID opens no session incident. This follows Microsoft's documentation and
hasn't run on those tiers.
Diagnostics retain private scope bindings for every referenced episode, including older generations; public
analytical projections expose only opaque scope keys. See [SQL Server replica coverage](providers/mssql.md#read-only-replicas)
for the current native identity gates and remaining source restrictions.

Baseline sources preserve stricter caller budgets and cap retained rows at 500 and statement time at one second. The
total native time is capped at 15 seconds for SQL Server and at five seconds for the other engines. Their native phase
ceilings are eight for SQL Server, six for PostgreSQL, twenty for MySQL/MariaDB and six for YugabyteDB. Setup and
prepared-statement phases count toward those limits; the counts are not a claim about server work per SQL statement.
These hard bounds do not establish production overhead under representative load.

After the native source has settled and its capture is sealed, the same source-independent diagnostic worker runs
for fleet collection, the standalone monitor and offline recovery. It references original rows by capture, manifest,
stream and ordinal instead of copying native evidence into an inline incident stream. Episode lifecycle
(`active`, `uncertain`, `resolved`, `no-longer-observed`, `not-followed`, `happened`) is independent of analysis status (`pending`,
`deferred`, `collecting`, `partial`, `analyzed`, `unresolved`). The first three mean that the question has no answer yet. A
reader isn't told when it starts to run, so `pending` can stay while it runs. Recovery closes an open question about the request itself, because it can't be read any more. Questions about
recorded work can stay pending. Failed or partial absence cannot clear
an episode. Absence-based recovery requires the matching native source, epoch, population and measurement scope;
an old epoch is not declared healthy when a different source generation is observed.

Every busy database has short waits all the time, so a poll opens an incident for a wait only in one of these cases:

- One request has waited for at least one second.
- At least five requests wait for the same thing in two complete polls in a row. They needn't be the same requests.
- The engine doesn't measure how long the wait lasts, and two polls in a row show the same request in the same kind of
  wait.

A request that waits for its client is judged by [what it has done](#a-client-that-has-stopped-reading) instead, where
the poll knows that.

A failed or partial poll in between neither counts nor starts over, but the second sighting has to come within 15 minutes.
Waits below these limits stay in the recorded activity. An incident that is already open goes on below them.

A request that has run for longer than the configured time opens an incident too. The server measures it from its start,
so a job that works in rounds, such as the one of change data capture, seems to run for days. A request in a pause of
its own opens no incident. That is a `WAITFOR` on SQL Server, also one that waits for a message, the health check that a
cluster repeats, a client that watches an event session, `pg_sleep` on PostgreSQL and YugabyteDB, and `SLEEP()` on MySQL
and MariaDB. ClickHouse doesn't say that a query sleeps now, but from version 21.10 on it counts how long `sleep()` and
`sleepEachRow()` have slept. There, a query pauses if that is at least half of its time. After a pause the time counts
from the first poll that sees the request at work again.

A poll that sees such a request for the first time can't know whether it pauses. So it opens an incident only if the
request was already running at the last poll, less than 15 minutes ago, and no poll has seen it pause. After a start of
the collector that takes one more poll. The incident still shows how long the server says that the request has run.

A poll takes at most 1,000 sessions. If you configure a lower `max_snapshot_rows`, that limit holds for the poll too. If
the server has more, the poll takes first those who block, wait or run something, and stops at its limit. The oldest
open transactions and the longest statements stay in the list, however many sessions wait. A poll that stopped can still
end an incident, because it counts how many sessions there are of each kind:

| Engine | Counted | What a poll can then end although it stopped at its limit |
|---|---|---|
| SQL Server and Azure SQL | Sessions that wait, that run a request, and that run nothing but have a transaction open | Lock waits, page waits and requests that ran for long |
| PostgreSQL | The same, and those that wait for a lock | The same |
| YugabyteDB | The same as SQL Server. A wait for a lock looks like other waits there | The same. A lock wait needs everybody who runs a request or has a transaction open |
| MySQL 8.0 and MariaDB 10.2, or later | The same as PostgreSQL, if the login has the PROCESS privilege | The same |
| ClickHouse and earlier releases of MySQL and MariaDB | None | Nothing |

If the poll has as many sessions of a kind as it counted, nobody of that kind is missing. If one is missing, the
incident stays open and [says why](#when-no-read-can-show-the-end). On PostgreSQL and YugabyteDB, a login that doesn't
see every session, or a session with `track_activities` off, leaves the number unknown. On PostgreSQL, so does a blocker
that the poll had left out and then read on its own, for the kinds that it belongs to by then.

A statement can spend most of an hour in such waits. So the collector keeps the longest lock waits that the polls of an
hour saw, each with everybody who took part, for a day. When a statement stands out in the query history of that hour
because it waited for locks, its finding and its incident also say who held it up in the waits that were seen, and in
how many polls. They count only if the history knows the waiting statement as one of its own queries.

A statement can also fail because it didn't get a lock in time, or because the server ended it to resolve a deadlock.
Then whoever held the lock is responsible. The incident of the failures names them if two things are known: the server's
own error gives one of these two reasons, and another incident saw the same statement wait for a lock at most a minute
before. Both need the same text in the same database, and the same session if the log has its number. The errors come
from SQL Server's `system_health` or event session (1222 and 1205) and from PostgreSQL's log (55P03 and 40P01). In
PostgreSQL, a client chooses its own lock timeout, so 55P03 alone opens no incident. Without a wait that was seen, the
incident says what is missing. Query histories only count failures, and the error logs of MySQL and
MariaDB don't have these errors, so nobody is named there. An incident about counted failures says so.

Everybody who waits behind the same session is one incident, for as long as that session's transaction goes on. Everybody
who waits for the same page is one incident too. Such waits come and go within milliseconds, so one poll without them
says little: the incident ends when the polls have covered 15 minutes without a wait for the page. If the wait returns
later, a new incident names the previous one. A follow-up about the page that comes too late is asked again when the
2nd, 4th, 8th, 16th poll and so on has seen the wait, until one finds it.

An incident can owe several different follow-up questions. Each keeps its own original evidence, admission,
result and answer. Completing one question does not discard another or replace the original analysis. All questions
share the existing resource budget and scheduler; adding a question does not grant another production-read
allowance. Planning resumes within an incident when its per-pass work limit is reached.

An open question that nobody can ask says why in its incident: its cost isn't approved, no recipe asks it, the settings
changed, its original sample is lost, nothing on the collector's disk proves which connection recorded that sample, or
the server refused it. The reason stays through later polls until the question can be asked, and then the incident says
that it waits for its turn. If two saved connections with different rights lead to the same database, the incident keeps
the reason of the one that gave it first, and only that one replaces it. After a restart of the server, or when the
connection of an incident leads to another server and no other saved connection leads back to the first one, the incident
says that its server no longer answers there. The collector doesn't ask the other server.

A question that got an answer isn't asked a second time, except about a page that many wait for. If the answer lacks
something, the incident goes on saying what was missing, also while later polls still see the request.

A later activity sample that loses a statement token cannot cancel an unanswered question about an already pinned
original. A token missing from the original remains missing. The native reader still checks the original request
against the current connection and refuses changed or unavailable participants.

The selected provider's static catalog is read without constructing a provider, resolving credentials or opening a
connection. A recipe declares its admission policy: a supported source-owned built-in safety policy, an authenticated
measured qualification, or unqualified. For a supported focused question from the current baseline, the worker
records `deferred` with `cost-unqualified` when neither permitted admission applies, or `unsupported` when no matching
recipe is declared.
An offline worker with no selected catalog preserves pending analysis rather than guessing provider support.
Catalog ordering does not change the durable analysis identity; changed recipe versions or budget envelopes do.

A focused question can be reconstructed from an authenticated retained baseline after the episode recovers.
Its native source, population, epoch, actor, statement, wait resource and original observation bounds must match.
This readiness establishes a question to investigate, not a resource owner, causal explanation or permission to
execute another native read.

Diagnostic revisions are typed facts in `CulpritOperationalV1`; full working-set checkpoints stay in recovery.
Both commits consume outbox quota and retain the original input obligation until analysis commits atomically.
An exact archive acknowledgement compacts a completed diagnostic step to its replay digest and capture receipt.
Superseded steps and acknowledged input metadata retire through the existing archive/eviction owner only after
working-set, evidence, focus and native-debt obligations release them. Restored payload bytes and their quota charge
retire together. Active episodes and resolved episodes with deferred analysis keep their required references.

Cold input restoration checks the exact pending obligation in the configured recovery store and verifies the local
retirement generation before installation. An already acknowledged input cannot become new work after its local
metadata was removed. An input whose original is intact in the outbox is not copied from the archive, so its rows count
once. An older capture still pending in recovery remains admissible; capture age, native sequence
and owner epoch never substitute for that exact check. A checkpoint from another analysis-controller version cannot
acknowledge the current version's native obligation.

Qualified page-wait and execution-grant investigations share the existing fleet scheduler. A durable immutable question owns its original
evidence pin; repeated baselines cannot enqueue competing work for that episode/stage. Periodic collection takes
precedence. Focused work must fit its native timeout, shutdown and resource gap before another periodic deadline.
After restart, a fresh baseline must establish the source behind the saved route before a focused job can run.

An execution-grant follow-up requires the original request, statement and independently qualified native member and
process generation. It reuses the existing current-request-memory reader and selects that exact participant before
SQL enrichment. A later grant row adds historical context; an empty result proves neither request disappearance nor
recovery. This question has its own finite receipt, and changing the question invalidates a different recipe's cost
approval. Its recipe remains cost-unqualified and adds no routine baseline query.

A shared-resource follow-up preserves the original database question and binds a separate positive operational
capture of its exact native member and process generation. Discovery labels, empty captures and unknown generations
cannot supply this authority. Its recipe and measured cost belong to that execution resource; the database's
activity population and generation are not substituted for shared ownership. The expected shared generation reaches
the native reader and is checked before page-header work. Native ownership comes from the existing read path, with
no additional periodic query.

The database and its explicit shared owner are separate page-wait stages, with one outstanding stage per episode.
An unresolved database lookup can progress to the shared stage; another alias for the same physical resource cannot
create duplicate work. Both stages retain their own finite completion receipts. The shared result updates the original
database incident, including after recovery, and never replaces its scope with a shared-resource head. A delayed
lookup older than a newer positive observation may add historical analysis but cannot clear that current incident.

Qualification requires an exact measured budget, reader version/revision and independently authenticated native-cost
artifact, interpreted by the selected provider's pure verifier. Client timing alone is insufficient. The reader
still rechecks native request, statement and resource identity before enrichment. Resolved incidents can retain
an owed investigation; the same observer preserves their original recovery proof when later evidence arrives.

The capture owner reports `not-started`, `quiescent` or `unconfirmed` separately from its result. Metadata-only retries
cannot clear older uncertainty. The scheduler retires a completed question after exact analysis consumption;
when recovery is configured, its archived result and analysis acknowledgement must also be verified. Cached evidence
does not count as analysis acknowledgement.

The owner writes admission lineage into the capture manifest before authentication or source description. An allocated
attempt retains its capture identity even when authentication, collection or storage fails; its manifest digest is
included when those exact bytes are available. Admission and attempt outcomes append immutable diagnostic revisions
through the existing outbox and recovery path. Checkpoints keep only the latest event digest. Failed native captures
remain incomplete and are not published as complete evidence; their diagnostic history can still be archived.
An unconfirmed shutdown keeps its source debt and scheduler obligation. The warehouse projection retains safe
identifiers, outcomes and recovery references while omitting private source targets, original SQL and qualification SQL.
`InvestigationContext` is included in analytical rows and `CulpritPublishedRangesV1`, including successful empty captures.

PostgreSQL Activity and focused blocking have source-owned built-in safety policies for the releases in the table
above. They can run automatically without an operator-created cost receipt. Their query ceilings include
setup: six for Activity and 25 for focused blocking. Stricter caller limits and the original resource cooldown
still apply. These policies establish bounded admission, rather than measured production overhead. Other recipes
retain their declared measured or unqualified status; the presence of a recipe never enables it automatically.
Saving an episode does not establish a completed root-cause investigation. Existing explicit page-target collection
remains separately bounded.

### When no read can show the end

An incident ends as `resolved` only when a read shows that the trouble is over. A read that doesn't show the trouble can
be unable to show that, and the incident becomes `uncertain`. It says why:

- The poll stopped at its limit, or can't say that it saw everything.
- The login lacks a right.
- The server no longer lists what the incident is about. That alone doesn't always mean that the trouble is over.
- Only two reads that follow each other could show that it got better, and these two can't tell.

If no read shows the trouble again for an hour, the incident ends as `no-longer-observed`. It says when the trouble was
last seen, which reads looked for it in vain, and that nobody knows whether it's over. The hour begins with the first of
these reads, and only another read that looked for the trouble ends it. A read that failed, or that the server refused,
counts for nothing. A read that shows the trouble starts the hour again. An incident whose database nobody reads for an
hour ends the same way.

After a failover, another server can answer on the same connection. If that one is the only copy that takes writes, on
an engine that says so, the first poll there ends the incidents of the old server's sessions as `resolved`. Otherwise
nothing proves that it took over. Then an incident of the old server stays open until both are true:

- Another server has answered for an hour in which the old one gave no answer on any connection.
- On each connection that reads this database, two reads that were due didn't come to the old server. Either they came
  to another one, or no server answered. So a server that is read every two hours keeps its incidents between two reads,
  although another copy is read every minute. A connection that rests, or whose server is too busy for a read, still
  counts as one that leads to it.

Then the incident ends as `no-longer-observed`, and says that another server answers now and that nobody knows whether
the trouble is over. The incidents of the new server go on. A server that nobody can reach keeps its incidents while no
other one answers for its database.

If the trouble shows up later, it's a new incident. For a day after the end, the new one names the one before it.

A MySQL replication group takes a member off its list a few seconds after the others lost it, so its incident can't
wait for that row. It ends as `resolved` when the same member is `ONLINE` again, or when as many members are `ONLINE` as
the list had with the failed one. Until then the incident says that the group runs without the member. If nobody brings
it back or replaces it, the incident ends after the hour like any other. The `cluster-health` check still reports a
group that can't lose a member, for as long as it has only one or two.

### Finite questions from retained signals

Retained non-session signals use the same scheduler, source admission, capture and offline answer worker:

- A native SQL Server cleanup boundary at least 30 minutes old can owe one bounded task-space capture. The first
  qualifying original pins its session and transaction generations. Short or unknown-age transactions remain
  observations and trigger no follow-up. Allocation counters and snapshot participants provide context; spills,
  version generation, capacity and the allocating query still require their own evidence.
- An incident about the failures of a statement can owe compilation context for the exact query incarnation that
  failed most often in its first hour. Later totals retain independent clocks and acquisition ownership. They establish neither the
  historical executor nor harmful parameter reuse, TVP behavior or the plan used by the failed executions.

Each answer keeps its original receipts and explicit evidence gaps. Recovery stops unadmitted cleanup work while
preserving admitted work and retained answers. Repeated observations cannot reopen a terminal question. Canonical
reading verifies every original row and EOF even when it retains only selected query rows and their original ordinals.
Public warehouse fields carry consistency metadata; reconstructing private scope or an answer requires authenticated
original recovery payloads.

### Targeted query and transaction evidence

These observations feed the same incident history and the derived warehouse diagnoses:

- **PostgreSQL lock queues:** a qualified relation-lock point can connect the original holder, a queued lock request
  and affected queries. Exact relation OIDs and native modes distinguish competing objects with the same name.
  A lock mode alone does not establish a DDL command or lock escalation; the holder's current SQL need not be the
  statement that acquired the lock.
- **SQL Server current work:** the original request's counters remain separate from later cached-plan metadata.
  A retained plan can identify a bound TVP or table-variable candidate without proving that it executed for the
  affected request, had particular input values or caused harmful plan reuse.
- **SQL Server worker queues:** the selected task/worker census retains assigned workers, native scheduler queues,
  blocking edges and unassigned or unknown workers. The answer names the session whose locks keep more than half of the
  workers waiting on the schedulers with a queue, even if that session runs nothing now. Otherwise it names the request
  with the most workers there, or says that each request has only one. A task count is not live DOP. An observed
  contribution does not establish an exclusive cause or identify the SQL that acquired a blocking lock.
- **PostgreSQL 16+ transaction metadata:** the public backend-subtransaction API supplies its own cache count and
  overflow flag. SLRU counters and observed xmin retainers keep independent clocks and scope. Transaction-ID lock
  counts, current SQL and an old snapshot cannot establish a SAVEPOINT loop or an exclusive SLRU cause.

Check the selected recipe's admission and role in the effective enrollment. A focused investigation needs its
own qualifying observation. Statement, total-time, row and byte ceilings apply to explicit collection, including stricter caller
limits. The retained-plan reader accounts for all 13 phases including setup and its final native binding check;
a caller allowing only 12 cannot complete that read. Correctness fixtures do not measure production CPU or I/O cost.

Admitted provider profiles bind their original native owner, known role and held connection inside the existing
reader. Approval retirement is permanent for that
source lifetime and is checked before routing, login, session setup, internal dispatch and final acceptance. This does not qualify built-in costs
or add a fallback to ordinary collection.

## PostgreSQL source coverage

PostgreSQL uses the same capture, outbox, fleet and delivery path as SQL Server. Configure PostgreSQL connections
with unattended saved credentials, then schedule only the collections the provider supports. SQL Server's example
schedules must not be copied wholesale: PostgreSQL has cumulative counters rather than Query Store intervals.

| Selection | Native observations | Suggested starting cadence |
|---|---|---|
| `snapshot: statement-counters` | `pg_stat_statements(false)`: calls, duration, rows, available buffers, WAL, I/O timings, planning, JIT and runtime distributions; all statements every two hours, at most 5,000, and in between at most 600 that have run; always the number and work of all | 5 minutes |
| `snapshot: operational` | Current-database health, conflicts, XID/MultiXact ages and subscription errors; shared counters use the explicit instance route above | 5 minutes |
| `activity` | Current-database client-backend metadata, native generations, state, transaction context and current wait names; episode analysis follows the sealed baseline | 3 minutes |
| `snapshot: replication` | Senders, local standby state and physical/current-database logical slots; unknown lag stays unknown | 10 minutes |
| `snapshot: settings` | Allowlisted effective settings, native unit/context/source, defaults and pending restart | 1 hour |
| `snapshot: tables`, `indexes`, `statistics` | Catalog size estimates, native usage/maintenance counters and safe planner summaries | 1 hour |
| `snapshot: statement-definitions` | Separately bounded, redacted normalized SQL text | 1 hour |
| `snapshot: columns`, `foreign-keys`, `check-constraints`, `objects`, `triggers`, `partitions` | Native object identities, attributes, relationships and expression fingerprints | 6 hours |
| `snapshot: sequences`, `cleanup` | Sequence bounds and current transaction/slot/prepared-transaction cleanup horizons | 1 hour |

These cadences are starting policies, not measured production budgets. The fleet's shared resource gap still applies
across profiles. The CLI uses `--collection statement-counters` for a point observation; JSON
schedules use `{"kind":"snapshot","dataset":"statement-counters"}`. Keep definitions and catalog work out of the
fast health profile. The collector does not run application statements, EXPLAIN, table scans or expression deparsing.
Native snapshots retain their explicit bounds and coverage; failed reads and identity changes cannot become complete
observations. Activity freezes and verifies its metadata before paging, preserving a capped positive prefix with
partial coverage. It names the lock that a session waits for, and asks for the blockers only of waits that last or pile
up. Its last question is for the SQL of statements that nobody knows yet. Everything else about locks is left to an investigation.

Counter values are current native totals or gauges, not fabricated time buckets. Per-entry reset timestamps are used
when PostgreSQL exposes them; a global reset does not prove each entry's lifetime. Unknown resets cannot establish
rates, and minimum/maximum statistics retain their separate reset epoch. Disabled I/O or planning instrumentation
may produce native zero totals; consult the captured settings before interpreting those totals as observed work.
Server-scoped observations must not be summed as if each database owns them. Settings retain native scope, context,
unit, default provenance and pending-restart state where available. PostgreSQL and YugabyteDB answer for the session
that asks, and Culprit sets a few limits for its own. Such a setting is kept with the value from before that. Its native
source is `user` or `database user` if `ALTER ROLE` gave that value to Culprit's own login, and `database` if `ALTER DATABASE`
gave it to every login there. Neither is the server's value. Without a source it is the server's own, and the server doesn't
say whether from a file, its command line or the built-in default. What the login itself sends, its application name, has no
value. None of this reveals every application's effective configuration.

Guarded Settings captures use the same native reader and checked conversion as scans, then the same `ConfigCheck`
and pure pipeline to publish `CulpritFindingsV1`. Their final header binds the actual native version, member/process,
selected database, acquisition bounds and observed role. PostgreSQL retains the raw cohort even when advice is
withheld: NULL or unavailable values, session-only settings, partial coverage and unqualified acquisition are explicit.
Maintenance advice that is inactive on a known standby is withheld; an unknown role is not treated as a primary.
A successful empty result does not turn unavailable checks into a healthy configuration verdict.

Full statistics visibility is required for complete activity and restricted native sources. Planner statistics also
need visibility of the selected relations. Metadata-only activity capture supports PostgreSQL 12+; native query IDs
are available from PostgreSQL 14 when exposed by the server. A wait name does not establish a measured wait duration
or a blocker. Other version-dependent fields are detected explicitly. Native tests run against owned fixtures;
optional package setup can upgrade PostgreSQL's base-image minor version, and the runner logs the actual restarted
server version. Managed-service permissions, TimescaleDB-specific storage and production source cost require their
own qualification.

Cleanup observations retain session, prepared-transaction and replication-slot identities, independent data and
catalog horizons, and source visibility. Qualification covers data and non-shared catalogs in the selected database;
shared catalogs remain unqualified for database-only captures, including on a primary. A standalone qualification
record survives empty holder sets. Session generation is distinct from transaction start; current/previous
query context does not identify the code that opened a transaction. Tied or partially observed horizons remain
multiple possible retainers, without a PID-only termination action or a guessed prepared-transaction name.
Standby session statistics do not expose every recovery horizon, so neither data nor catalog boundaries are qualified
there. The scan and collector consume the same native observations.

PostgreSQL supplies a deadlock counter, not retained SQL-accessible deadlock graphs. The counter is included in
operational observations. Graphs still require server logs, which the app's existing importer can parse; a scheduled
PostgreSQL `deadlock-history` collection is explicitly unsupported. Query/runtime interval history, historical wait
events, CPU utilization, application parameters and executed plans are not invented from current statistics.

### Scheduled PostgreSQL log pickup

PostgreSQL shows some troubles only in its server log: a failed statement, and who ran it. No query returns them without
extra rights, so the collector reads the log's files. It needs to run where it can read them, for example on the server
itself or with the log folder mounted read-only. If it can't, it can read [the log through the
connection](#the-log-through-the-connection).

If nothing reads the log of a server, the event `monitoring-enrollment` says that once for the server, with the
reason `log-not-read`, what Culprit can't see there and what to switch on. A report about the hours of one of its databases
says the same if nobody read the log in that time. Neither is an incident.

Let the server write a JSON log, which PostgreSQL has since version 15, or a CSV log. Its times have to be in UTC, because
the collector leaves out an entry whose time zone it doesn't know:

```ini
logging_collector = on
log_destination = 'jsonlog'
log_timezone = 'UTC'
```

Assign a shared PostgreSQL instance to a fleet target, give it an explicit snapshot schedule with the dataset
`native-failures`, and name the folder and the files in the top-level collector configuration:

```json
{
  "file_feeds": [
    {
      "target": "orders-primary-logs",
      "stream": "orders-primary-json",
      "files": { "folder": { "path": "/var/log/postgresql", "names": "postgresql-*.json" } },
      "decoder": { "engine": "postgres", "format": "json" }
    }
  ]
}
```

`names` is the name of a file, in which `*` stands for any characters. Choose `json`, or `csv` for a CSV log.
[PostgreSQL logging formats and rotation](https://www.postgresql.org/docs/18/runtime-config-logging.html)

- The folder and the names come only from this configuration. The collector reads regular files directly in this folder, and
  follows a link only to a file in the same folder.
- The first read starts with the newest file. Later reads go on where the last one stopped, and read a file to its end
  before the next one. The order comes from the time of the first entry of each file, not from its name.
- Entries from before the server's last start are left out, because nobody knows which run wrote them. The collector learns the
  start from its other reads of the same connection: the polls of a database, or the state of the whole server. Until the
  first answer the log waits, so a connection that is only used for the log can't read a folder.
- One read handles up to 8 MiB of one file, within the budget of the schedule. Of a statement that is longer than 64 KiB
  the failure shows the beginning. An entry that is longer than one read is left out, and the next read goes on behind it.
- The coverage says what was left out: entries of an earlier run, entries without a time zone, entries that can't be read,
  older files, and the rest of a file that was gone or overwritten before the collector had read it.
- Entries without a time zone and entries that can't be read stay missing until somebody sets `log_timezone` to `UTC` or
  corrects `decoder`. So the collector's output says so after each read, and the report about the hours of a database names
  them. If a read could use no failure at all, the report says that the log wasn't read.

#### The log through the connection

The collector can also read the log of PostgreSQL 15 and later through the connection that it has anyway, without a folder that it
can open. With standard monitoring it does that by itself, every 5 minutes, for each target that is a whole PostgreSQL instance
(`"subject": { "kind": "shared", … }`). No schedule has to name it. It begins as soon as the function from the three steps below is
there, also if you created it before you updated the collector. Until then it asks only for the settings and the rights, and no
incident and no warning comes from that. To keep it from reading the log, don't create the function, or take `EXECUTE` on it away
from the login. If the configuration names log files for a server, the collector reads those and not the log through the
connection, so no failure is there twice. Before PostgreSQL 15, it reads only the files.

1. Let the server write a JSON or a CSV log with its times in UTC, as above.
2. Let the login list the files of the log: `GRANT pg_monitor TO culprit_reader;`
3. Create a function that gives the login a part of the log and nothing else. Run this script as a superuser in the database that
   the collector connects to, with the name of your login in place of `culprit_reader`:

```sql
BEGIN;
CREATE ROLE culprit_log_owner NOLOGIN;
GRANT pg_monitor TO culprit_log_owner;
GRANT EXECUTE ON FUNCTION pg_read_binary_file(text, bigint, bigint, boolean) TO culprit_log_owner;
CREATE SCHEMA culprit;
CREATE FUNCTION culprit.read_log(file text, start bigint, bytes integer) RETURNS bytea
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF start < 0 OR bytes < 1 OR bytes > 1048576 THEN
    RAISE EXCEPTION 'start must be 0 or more, and bytes from 1 to 1048576';
  END IF;
  IF strpos(file, '/') > 0 OR strpos(file, chr(92)) > 0
    OR NOT (right(file, 5) = '.json' OR right(file, 4) = '.csv')
    OR NOT EXISTS (SELECT FROM pg_ls_logdir() AS listed WHERE listed.name = file) THEN
    RAISE EXCEPTION 'the folder of the server log has no JSON or CSV log with this name';
  END IF;
  RETURN pg_read_binary_file(current_setting('log_directory') || '/' || file, start, bytes, true);
END $$;
ALTER FUNCTION culprit.read_log(text, bigint, integer) OWNER TO culprit_log_owner;
REVOKE EXECUTE ON FUNCTION culprit.read_log(text, bigint, integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA culprit TO culprit_reader;
GRANT EXECUTE ON FUNCTION culprit.read_log(text, bigint, integer) TO culprit_reader;
COMMIT;
```

- The role `culprit_log_owner` is there for the whole server, and everything else in the script only for one database. If the
  collector moves to another database of this server, run the script there without the line `CREATE ROLE`, or all of it fails.
- **Whoever may execute this function can read the whole log, also the values in the statements that the server logs.** Give it
  to the login of the collector only.
- The function takes the name of a file, never a path, and only one that the server itself lists in the folder of its log
  and that ends with `.json` or `.csv`. One call gives at most 1 MiB. The server lists a link like a file, so the
  function also follows a link that somebody put into that folder. Only who may write there on the server can do that.
- The function runs with the rights of its owner. The script creates `culprit_log_owner` for that, which isn't a superuser and can't
  log in. It needs two rights. `pg_monitor` lets it list the files and see in which folder they are. `EXECUTE` on
  `pg_read_binary_file` lets it read them, and the role `pg_read_server_files` doesn't include that. Only if `log_directory` is a
  relative path with `..` does it need `pg_read_server_files` too, because the server refuses such a path otherwise.
- Culprit calls the function only if its owner and the owner of the schema `culprit` both have these two rights, as a superuser
  does too, and only the one with exactly these three arguments. So nobody with fewer rights can put one of their own in its place.
- If the script says that the schema `culprit` already exists, it changes nothing. Somebody created that schema before, and its owner
  could replace the function. Look at who owns it and what is in it: `\dn+ culprit` and `\df+ culprit.*` in `psql`. If nobody needs
  it, drop it and run the script again. Otherwise give another name to it first, with `ALTER SCHEMA culprit RENAME TO`.
- Don't give the login of the collector `pg_read_binary_file` itself. With that it could read every file of the server, also the one with the
  password hashes.
- What Culprit keeps of an entry is the same as from a log file, with the values in its statement hidden. The rest of the log stays
  in the collector's memory until the read ends.
- If a step is missing, the collector names it once, and every other read goes on. Nothing has failed then. The same holds for a
  log that has no entry yet: the collector reads the first one that the server writes. Until then `needs` in
  `culprit_collector_schedule_refused` is the name of that log, `jsonlog` or `csvlog`.
- All of this was tried on servers of our own with PostgreSQL 15 to 19, and not yet on a managed service. There, nobody may be a
  superuser, and then the script can fail because nobody may give away `pg_read_binary_file`. If it fails, it changes nothing.
- On PostgreSQL 15 to 18, a read cost the server 0.04 s of processor time with 10 files in the folder of the log, and 0.11 s with
  1,000. No statement took longer than 0.05 s. Without the function it costs less, because it stops before the files.
- A read takes at most 4 MiB. If more than 16 MiB are unread, the collector goes on with the newest entries, and the coverage says
  from when to when entries were left out.

#### A list of the files instead of the folder

If something else moves the files, for example a shipper that copies them to another machine, it can keep a rotation
inventory beside them. Use `"files": { "inventory": "/mnt/orders-pg-logs/rotation.json" }`. The inventory vouches for the order of
the files and for the run of the server that wrote each of them. So the collector stops at a gap in it, and doesn't need to
poll the server.

PostgreSQL's `current_logfiles` identifies the files currently open. The process that observes each segment supplies the
ordered history, the native instance identity from the target's `subject.resource`, and the RFC 3339 PostgreSQL postmaster
start time for each segment. Obtain that generation from `pg_postmaster_start_time()` on the bound instance.

```json
{
  "stream": "orders-primary-json",
  "resource": {
    "engine": "postgres",
    "kind": "instance",
    "namespace": { "id": "cluster-system-identifier", "qualifiers": {} },
    "native": { "id": "member-identity", "qualifiers": {} }
  },
  "decoder": { "engine": "postgres", "format": "json" },
  "segments": [
    { "sequence": 0, "file": "postgres-first.json", "epoch": "2026-11-28T01:00:00Z", "sealed_bytes": 2677 },
    { "sequence": 1, "file": "postgres-next.json", "epoch": "2026-11-28T01:00:00Z", "sealed_bytes": null }
  ]
}
```

Replace the example IDs, epoch, filenames, and sealed byte count with values from the source. Start the
stream at sequence zero. Append complete native records to the current file. On rotation, record its final
byte length, list the next consecutive segment, and atomically replace the inventory. Keep each file
available until its sealed end has been accepted. Keep records from distinct server generations in separate
segments. The producer owns the inventory and the append-only files. The collector needs read access to
that directory. An explicit route used exclusively for files can run with only saved connection metadata.

One scheduled read of an inventory handles one bounded page in one segment. It checks up to 1 MiB of input under the
configured collection budget, with at most 1,024 examined records. Of a statement that is longer than 64 KiB the failure
shows the beginning. A record that is longer than one page is left out, which the coverage says, and the next read goes on
behind it. Only if its end isn't within the `total_bytes` of the budget does the log stop there. The collector
rereads the consumed bytes on the same handle before publishing. The inventory is limited to 128 KiB and
256 listed segments. A partial record waits for more bytes. A malformed record, a replacement file or a
retention gap leaves the last accepted offset available for retry. The private manifest binds the file
identity, segment, byte offset and fingerprint to the original capture. The public coverage reports the
bytes consumed and whether the reader reached the declared sealed end.

The local outbox commits the cursor with the original. The recovery store advances the same cursor when
it archives that original. A fresh collector volume resumes at the archived boundary. During a mid-file
resume, the source mount must present the same filesystem identity for the open segment. Copying that
segment to a different file causes the collector to stop and retain the checkpoint. Preserve the source
files until archival if the collector volume may be lost. SQLSTATE, native event time when qualified, and
validated deadlock edges survive replay. A failure names the login, the application, the host and the database, and it
shows the statement without its values. Culprit keeps nothing of the message, its detail, its context and its hint,
because these can repeat a value of a table. A server can refuse a statement before it knows what each part means. Then
nobody can say which parts are values: in `'O'Brien'`, half of a customer's name stands outside of the apostrophes, and
a value without quotes looks like the name of a column. So the failure says that instead of showing the statement. This
goes for all errors of class 42 but a missing right (42501), operator (42883) or table (42P01), for a missing schema
(3F000), for a name of four parts (0A000), and for each statement that the server refuses in an aborted transaction
(25P02). It goes for a supplied log file too.

### Scheduled YugabyteDB log pickup

A YugabyteDB node also shows a failed statement and a deadlock only in its log. YSQL writes that log as PostgreSQL 15 does, so
the section above counts for it too: the event and the report that name an unread log, the folder and its rules, and the
inventory. These parts differ.

Let each TServer write a JSON log in UTC. Add this to the flag `ysql_pg_conf_csv`, and restart the TServer:

```text
--ysql_pg_conf_csv=log_destination=jsonlog,log_timezone=UTC
```

`yugabyted` takes it as `--tserver_flags="ysql_pg_conf_csv={log_destination=jsonlog,log_timezone=UTC}"`. Choose `csvlog` for a
CSV log.

Each node has a log of its own, so each needs a target whose subject is the node. Everything else that the collector reads
from YugabyteDB belongs to a database. Give the node a second target with the connection and the `admission_group` of a database.
This connection has to lead to that node, because the collector learns from its polls when the node started.

```json
{
  "id": "orders-node-1-log",
  "connection": "orders-node-1",
  "shard": "orders",
  "admission_group": "orders-node-1",
  "subject": {
    "kind": "shared",
    "resource": {
      "engine": "yugabyte",
      "kind": "node",
      "namespace": { "id": "yugabyte-tserver-uuid", "qualifiers": {} },
      "native": { "id": "3d2d9e10555b4ae2a683a8402505e411", "qualifiers": {} }
    }
  },
  "schedules": [
    {
      "id": "yugabyte.native-failures",
      "every_seconds": 60,
      "jitter_seconds": 5,
      "collection": { "kind": "snapshot", "dataset": "native-failures" }
    }
  ]
}
```

The ID is the `uuid` of this TServer in `SELECT host, uuid FROM yb_servers()`, without hyphens. The feed names the target and the
folder `tserver/logs` in the node's data directory:

```json
{
  "target": "orders-node-1-log",
  "stream": "orders-node-1-json",
  "files": { "folder": { "path": "/mnt/d0/yb-data/tserver/logs", "names": "postgresql-*.json" } },
  "decoder": { "engine": "yugabyte", "format": "yugabyte-json" }
}
```

Choose `yugabyte-csv` with `postgresql-*.csv` for a CSV log. The same folder always has a `.log` file too, so the names have to end
in `.json` or `.csv`.

- An incident about a deadlock names the session that the node ended, with its statement, and the IDs of the other transactions.
  The log doesn't say to which sessions those belonged.
- A node of 2026.1 logs `YB004` for a deadlock, where the application gets `40P01`. Culprit shows the code of the application.
  `YB001`, `YB002` and `YB003` are `40001`.

## Other provider source coverage

All providers use the same capture, outbox, recovery, diagnostic and delivery components. Native readers own SQL,
permissions, cancellation and measurement meaning; the scheduler and ADX adapter do not select database-specific
queries. Unsupported selections fail explicitly rather than returning a complete empty observation.

| Provider | Point observations | Activity and retained evidence |
|---|---|---|
| MySQL / MariaDB | Statement counters and definitions; operational, settings, tables, indexes, columns, foreign keys, check constraints, objects, triggers, partitions, statistics, replication, sequences and cleanup | Default-database connection metadata baseline; InnoDB's latest deadlock report, with limited retention |
| YugabyteDB | Node-local statement counters and definitions; operational, settings, tables, indexes, columns, foreign keys, constraints, objects, triggers, partitions, statistics and retained plans | Local YSQL client/connection-manager metadata baseline; sampled ASH and retained terminations are separate operational observations |
| SQLite | Settings, operational file metadata, tables, indexes, columns, foreign keys, objects, triggers, statistics and sequences | No server sessions, native statement counters or retained deadlock history |

Keep the three-minute activity and five-minute health cadences as conservative starting policies, subject to the
shared resource gap. Catalogs and definitions belong in slower profiles. These are policy defaults, not measured
production overhead guarantees. Native fixture tests exercise capture, cancellation, restart/replay and ADX
projection; production load qualification and the live ADX round trip remain separate.

MySQL and MariaDB Standard Settings read an allowlist from `SHOW GLOBAL VARIABLES` and use the same
checked conversion and `ConfigCheck` as scans. Global values keep server scope even though acquisition uses a
selected database. Captured product/version chooses the native format; default hints are identified as catalog
values, not a native default verdict. Missing values remain unknown, and saved values or pending-restart state are
not inferred. This Settings route can use an authenticated native owner with Performance Schema disabled; it does
not enable Performance Schema or make Activity/statement instrumentation available.

MySQL and MariaDB retain exact picosecond counters. Digest entry eviction and independent resets remain unknown
unless native evidence establishes them. Disabled instrumentation, insufficient visibility and calls that the server
counted without a digest since the read before prevent complete coverage. Column-statistics histogram export contains metadata, never histogram values. The
deadlock source can miss overwritten reports between polls; repeated reads do not create new historical events.

MySQL's separate `runtime-distributions` selection reads existing digest-summary quantiles and duration histograms
through the scan's native projection and decoder. Its fixed ceilings are 128 selected digests, 4,096 native bins,
256 exported distribution points, 24 owned query phases (including setup, prepare and execute), two seconds per
statement and ten seconds overall, with stricter caller limits preserved. SQL text is not fetched and application
work is not executed. Summary and histogram clocks come from their own native reads, and their counters remain
independently resettable. The bounded subset
is neither a complete workload nor a top-query inventory. Unsupported native sources remain unavailable.
These row/time/byte limits do not qualify native server cost under representative production load.

Yugabyte exports node scope, not fabricated cluster totals or PostgreSQL heap/buffer statistics. Native fan-out
is capped before expensive distributed lookups. ASH is sampled task activity, not CPU time. QPM is an independently
evictable plan cache; its averages are not converted into exact duration totals, and it requires effective
`pg_read_all_stats` access because the verified server's foreign-role redaction path is unsafe. CPU and memory
observations describe shared hosts/TServers. Optional native features can remain unavailable.

Activity retains positive native facts separately from missing ownership or optional detail. Later episode analysis
preserves the last verified evidence when a condition cannot be measured. Partial absence becomes `uncertain`,
without a fabricated fresh observation or recovery. Revisions describe evidence and lifecycle; notification
throttling is separate.

SQLite opens files read-only with trusted schema disabled. Its background metadata read has a 250 ms ceiling,
releases its transaction and closes the file before destination paging, and validates file identity through
completion. It does not run `dbstat`, execute application statements or export schema/default bodies. Framework
query logs remain separate app-supplied evidence, not native telemetry history.

Timescale uses the PostgreSQL reader and native counter semantics. Hypertable/chunk-specific size aggregation is
not part of background telemetry; base relation observations must not be interpreted as logical hypertable totals.
SQL Server profile availability and authority remain native-source decisions. Local boxed-server fixture coverage
does not qualify Azure topology, managed permissions or production overhead.

The export format, delivery schema digest and preparation version are strict contract identities. Their current
definitions are owned by [the capture protocol](../crates/culprit-protocol/src/custody.rs),
[the shared schema catalog](../crates/culprit-evidence/src/analytical/catalog.rs) and
[preparation](../crates/culprit-evidence/src/analytical/prepared.rs). Generate assets with the same collector build
that will deliver the data. Incompatible contracts require new collector/recovery state; there is no migration of
old saved captures. SQL text and retained plans pass through the common payload inventory and redaction rules.

[pvs-fields]: https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-views/sys-dm-tran-persistent-version-store-stats

## Recovery and activation

Cloud resources and permissions are provisioned separately. The explicit initialization command creates only a new
recovery namespace and refuses to overwrite an existing one:

```sh
culprit collect service init --config collector.json
```

Before activating an owner, independently establish that the previous owner's SQL requests have stopped:

```sh
culprit collect service run --config collector.json --source-quiescent
```

The flag asserts source quiescence for this activation; a Blob epoch or a missing local volume does not prove it.
The workspace's source journal fences the saved connection ID. A rename or settings edit keeps the same fence.
Other saved routes and draft connection tests have separate admission. Do not force-delete an owner, delete its
journals, or treat an expired storage lease as permission to resume SQL.

When nobody can confirm that a read has stopped, the collector holds that connection's `admission_group`: one server or
one pool. None of its databases is read until the workspace's record says that the read has ended, also after a restart.
Other groups, archive delivery and analysis go on. A finite `--max-work` run goes on with the other groups too. If only
held groups are left, it waits about seven minutes. It ends with an error if a group is still held then. The log reports
`source-held` with the group, the connection, the observation, how long it has been held and the next check, and
`source-released` at the end. `/ready` lists each held group with the reason. It answers 503 only if every group of the
shard is held, or if a hold needs an operator: the answer will never tell, or an hour has passed.
`/metrics` has `culprit_collector_source_held_seconds` and `culprit_collector_source_next_check_seconds` with the group
as their label. The first one also has the label `ends`: `by-itself` or `when-confirmed`.

Only a statement can still run, and the settings that Culprit sends first on every connection are statements, too. A
connection that was given up before them holds nothing, whether the server never answered or stopped in the middle of the
login.

A hold ends in one of three ways: the server says that the read has ended, the server's own time limit has ended it by
now, or somebody acknowledges it.

The server is asked about the lost read: one minute later, then after twice the time, up to every 15 minutes. A question
runs beside the reads of the other groups, which don't wait for its answer. Each group gets one question at a time, and
at most four are on their way at once. A collector that is stopped waits for the ones that it has already asked. The
workspace's record names every session before its first read, so this also works after the collector was killed. The
question goes to the same database over one or two short connections of its own, with the same login:

| Engine | What is read | What ends the hold |
|---|---|---|
| SQL Server | `sys.dm_exec_sessions` | the session sleeps or is gone, its server process was restarted, or the read-write replica moved to another one |
| PostgreSQL, YugabyteDB | `pg_stat_activity` | the session is idle or gone, or its server was restarted |
| MySQL, MariaDB | `information_schema.PROCESSLIST` | the connection sleeps or is gone, or its server was restarted |
| ClickHouse | `system.processes` | no statement of the HTTP session runs any more, also after a restart |
| SQLite | nothing, because a thread of the collector reads the file | the thread has closed the file, or its process is gone |

After a restart, the server that answers has to be the one that ran the read. Its process has to have started after the
session was written down, by the server's own clock. ClickHouse needs no clock for this, because the ID of a statement is
never used again. This names a server over a restart, and every login may read it:

| Engine | What names the server | When a restart proves nothing |
|---|---|---|
| PostgreSQL | the system identifier and the timeline | on a standby, because its primary and the other standbys have the same ones, and on Amazon Aurora |
| YugabyteDB | the ID of the node's tablet server | before 2026.1, if the node doesn't show its ID after the restart |
| MySQL | `server_uuid`, from the data directory | on Amazon Aurora, because its instances share one storage and nothing documents that each has a `server_uuid` of its own |
| MariaDB | `server_uid`, from the network card and the port | on a release without it (before August 2024), and in a container that gets another network card. Docker can do that at every restart unless `--mac-address` is set |
| ClickHouse | `serverUUID()`, from the data directory | never |

Culprit recognizes Aurora MySQL by any setting whose name begins with `aurora`, and Aurora PostgreSQL by its function
`aurora_version()`. Neither was tested on a real Aurora.

Where a server refuses to name itself, Culprit remembers that and doesn't ask it again with every connection. After you
granted the right or upgraded the server, restart the collector.

A copy of the data directory has the name of its original. If it is started later under the same address, it looks like a
restart.

Everything else is no proof, and the log says why:

- The login doesn't see the session. SQL Server shows other sessions only with `VIEW DATABASE STATE` (Azure SQL
  Database) or `VIEW SERVER STATE` (elsewhere). On the other engines every login sees its own sessions. On PostgreSQL
  and YugabyteDB `track_activities` has to be on, and ClickHouse needs `SELECT` on `system.processes`.
- Another server answers: after a failover or behind a load balancer, or after a restart that the table above excludes.
  The next question may reach the right one.
- The session has no name in the record. This happens behind a connection pooler or a proxy that gives the login another
  process ID than the one that reads.

#### When a hold ends by itself

On PostgreSQL, YugabyteDB, MySQL and MariaDB the server ends a statement at a time limit, also if it never hears that its
client has gone. So the group goes on by itself after a safe wait, even if nobody can ask the server. All of this has to
be in the record that was written before the read was sent:

- The server read its limit back in that session, after the session's last setting. That Culprit asked for a limit isn't
  enough.
- The limit covers the statement that was sent last:

  | Engine | Limit | What it ends |
  |---|---|---|
  | PostgreSQL, YugabyteDB | `statement_timeout` | every statement |
  | MariaDB | `max_statement_time` | every statement that runs, but not one that is still being prepared |
  | MySQL | `max_execution_time` | only a `SELECT` that runs. `SHOW` and a statement that is still being prepared have no limit |

  YugabyteDB can run a statement a second time, with a new limit, if the schema has changed meanwhile. Culprit sends its
  reads in a way that [keeps the server from doing that](providers/yugabyte.md#limits-and-evidence).

- Every connection of the read had confirmed its settings. If they were sent and never answered, nobody knows which limit
  that session has, so only an answer or an acknowledgement ends the hold.
- No proxy or connection pooler stands between the collector and the server. Behind one, the session that confirmed the
  limit may not be the one that ran the read. Culprit compares the ID that the login was answered with and the ID of the
  session that answers. Both have to be equal in the last three connections to that server, with a different ID each
  time, since the collector started. One that differs begins the count again. If the collector had just started, its
  first holds therefore don't end by themselves.
- The server's last answer isn't that the read still runs. If it says so after the wait is over, the limit doesn't work,
  and only an answer or an acknowledgement ends the hold.
- The server also said how long it goes on sending to a client that no longer reads, because the limit above doesn't
  always end that. On MySQL and MariaDB that's `net_write_timeout`. On PostgreSQL and YugabyteDB it's `tcp_user_timeout`,
  which the collector sets to 60 seconds in its own session if the server has none. PostgreSQL before 12, YugabyteDB
  releases based on it and connections through a Unix socket don't have it, so their holds don't end by themselves.
  In tests on PostgreSQL 15 to 18, YugabyteDB 2026.1, MySQL 8.0 and 8.4, and MariaDB 10.6, 10.11 and 11.8, this limit
  ended the statement whose client no longer read. PostgreSQL 12 to 14 have it too, but weren't tested.

The wait is three times the sum of both limits, as the server read them back, and at least five minutes. If a server goes
on sending for 20 minutes, the group waits for more than an hour. The time counts only while the collector runs.
After a restart the wait begins again. During the wait the server is still asked, and nothing else is read from the group.

After the wait one read goes first, on a new connection. The others of the group follow when it has come back complete.
If it hasn't, the next single read follows a minute later. After three such reads the group waits as long as after a new
loss of contact. If contact is lost again before a read was complete, the next wait is twice as long, up to an hour. A
restart forgets how often that happened, but not the hold.

The log says with each `source-held` when the group goes on by itself, as `resumes_seconds` in JSON, and `/metrics` has
`culprit_collector_source_resumes_seconds` for it. The `source-released` at the end has `ended_by_time_limit`. After three
incomplete reads the log reports `source-paused` and, at the end of that wait, `source-tried-again`. If a group has
several lost reads, it goes on by itself only if each of them does.

SQL Server has no such limit, and ClickHouse isn't part of this rule. Their holds end with an answer or an
acknowledgement.

One proxy can't be recognized: Pgpool-II with load balancing for each statement passes the ID of one server on, and may
send the read to another one. Then a hold ends by time although this rule isn't meant for it. The worst that can follow is
one more read, at least five minutes later, on a server whose limit was confirmed for another session. If you use it like
this, give the collector a connection to one of the servers.

A database that was dropped during the lost read can't be asked, because the question goes to the same database. Its
server or pool is then held until the time limit ends the hold or somebody acts, although the read is over. After an hour
`/ready` answers 503 and names the command. Verify on the server that the session has ended, then acknowledge the
observation with the command in the [guide](guide.md#collect-native-telemetry-to-files). The collector can keep running.

If the workspace's record of a connection can't be read, only that connection is refused. The log names the connection
and the file. If the queue remembers a lost read of it as well, its group is held. Verify that no earlier read still
runs, then delete that file. A held group gets a new record at the next check, and the acknowledgement works again.

If a saved connection leads to another database than before, for example because the database was restored or created
again under its name, the collector no longer reads that connection. Its other databases go on, also those in the same
pool. A renamed database is still the same one. The log reports `database-changed` with both databases, and `/ready`
names them and answers 503 until somebody decides:

- If the connection is wrong, correct it and restart the collector.
- If the new database is right, accept it:

  ```sh
  culprit collect admission accept-database CONNECTION --state STATE_DIRECTORY
  ```

  `STATE_DIRECTORY` is the state directory that the log and `/ready` show. A running collector notices within a minute
  and reports `database-accepted`. It reads the new database from the beginning. Everything in the archive and in the
  warehouse stays, and so do the recorded gaps.

After a restart the collector reads each of these connections once more, and holds it again if it still leads to the
other database. A finite `--max-work` run ends with an error if only such databases are left.

To recover and deliver data without source credentials or a source-quiescence assertion, run:

```sh
culprit collect service run --config collector.json --delivery-only
```

This mode opens no database connection and does not resolve source credentials. It restores and analyzes sealed native inputs,
then continues archive and analytical delivery. A diagnostic-only allocation epoch permits derived captures while
native allocation stays disabled; it never clears or bypasses native debt. The mode cannot be combined with
`--source-quiescent` or `--max-work`. Keep the original destination contract and recovery namespace. Source schedules
are explicitly disabled in health metrics.

A start waits for the archive twice: until it owns the recovery namespace, and until it has read two lists there. They
name the last diagnosis of each database and the captures without a diagnosis, and they carry the highest number of a
capture. Without the ownership another collector could read the same databases, and without that number two captures
could have the same one. So while the archive doesn't answer at a start, no database is watched. `/ready` says since when
the collector waits, and for which archive.

Then the reads begin, and what the outbox lacks comes back beside them: the last diagnoses first, then the captures,
oldest first for each database. Both are independent of unfinished warehouse publication, so a capture that was already
analyzed doesn't return only because its delivery is late. Restoration uses bounded pages, checksums and cursor checks,
and it never takes more room than the outbox has.

- A database whose last diagnosis is still missing is read as usual. Its captures wait and are analyzed in their order
  as soon as it is back, so an incident that began meanwhile has its real start. The follow-up questions of an incident
  come from its diagnosis, so nobody asks them for such a database until then. `/ready` counts these databases as
  `diagnosis-returning`. They don't begin with an empty history after a while, because nothing could join the earlier
  incidents to it later.
- The captures that came after one that only the archive has wait for that one.
- A database with everything here waits for nothing.
- The reads leave room in the outbox for one returning capture. In a full outbox the newer captures of its database
  couldn't leave before it.
- What the archive can't give back is given up after two tries, as [work that failed](#what-ends-the-collector-and-what-only-fails).
  Its database then goes on without it.

A run with `--max-work` or `--source-quiescent` restores everything before it does anything else.

Restored aliases and endpoint/database display labels do not authorize a native route. Original target, source,
epoch, generations and analysis policy remain evidence. A delayed focused result requires its exact authenticated
baseline parent; missing local evidence may be hydrated from the configured recovery store without a source
connection, while corrupt local evidence is rejected. A failed restoration never clears earlier episodes, and the service
reports a database that has to begin a new history.

Unfinished analytical deliveries hydrate incrementally after startup, within a local metadata budget. Native
archiving has a separate journal and I/O loop, so stalled warehouse readback or a full analytical journal cannot
prevent archival of new captures. Current discovery walks a bounded newest-first window independently of the
historical recovery cursor, refreshing on native commits and periodically. Each lane retains at most one verified
manifest under backpressure. Historical hydration leaves 64 MiB and 128 entries of the analytical journal's budget
available for current observations; exhausting the remaining budget backpressures current work too. Both recent
observations and older backlog receive delivery work. Verified
manifests are cached within bounded process-local limits; restarting reopens their authoritative recovery commits.

An answer from the warehouse that can't be read counts as a failed request, whatever its HTTP status. The range is tried
again after at most five minutes, like after any failed request. Delivery gives a range up only after 10,000 failures, or
at once when the warehouse shows other rows than the archive has, or when its tables or the destination have changed. A
failure that no rule expects is [work that failed](#what-ends-the-collector-and-what-only-fails).

If the archive lists a range but answers that its manifest is missing or damaged, delivery reports the range once, counts
it with its own quarantined ranges and goes on with the next one. After a restart it looks at the range again. When the
archive doesn't answer at all, the search stops and tries again later.

Eight ranges are delivered side by side, so a slow answer from the warehouse holds up only its own range. The archive
tells delivery about each new range at once. When the warehouse answers that it gets too many requests, all eight pause
together, and that uses up none of a range's attempts. A large manifest waits until there is memory for it. After half
a minute nothing else may start ahead of it. It then waits only for the steps that are already running, and each of
them may take as long as one request to the destination: five minutes at most by default.

On the scratch volume, the files of all batches that are being sent take up to 1 GiB together.
With the shipped limits, the outbox, the journals and these files take at most about 6 GiB, so they fit the shipped
volume of 10 GiB. Enlarge the volume before you raise `max_bytes`: the outbox can take three times that much on disk.

Delivery holds up to 128 MiB of manifests in memory. It asks ADX four things at a time and accepts up to 16 MiB for each
answer, so the answers take up to 64 MiB before they are parsed. The memory limit of 2 GiB in the shipped Kubernetes files
leaves room for both. The collector doesn't check its memory limit when it starts.

Native archive commits precede analytical dispatch. Successful upload alone does not publish a range: readback
must establish exact distinct row membership and every projected field, then the exact completion record. Verified
publication removes the range from the remote unfinished index; native history and captured-range receipts remain.
Cold recovery therefore follows unfinished work instead of replaying years of published history. The index keeps rows
of commit numbers, and an outage of the warehouse is one row, however long it lasts. So the collector goes on for as
long as the archive's storage has room, and delivers the oldest ranges first afterwards. The index is bounded at 20,000
rows per namespace. Only that many ranges that were set aside one by one can fill it; then new remote commits stop, and
eventually source admission through quota. From 5,000 undelivered ranges on, `/ready` names the warehouse.
One native range is limited to 100,000 exported records and 1 GiB; background configuration rejects source budgets
that could exceed the record envelope. These are hard bounds, not measured throughput or memory guarantees.

Acknowledged batches and receipt pages survive restart. A lost acknowledgement can cause an idempotent retry.
Delivery failure does not cancel an unrelated source read. Shutdown settles native ownership and the current bounded
delivery transition, leaving the remaining backlog durable rather than waiting for the destination to recover.

The archive worker checks for an eligible local capture to retire even while new captures are arriving.
Retirement requires a verified remote commit, settled source work and no outstanding pin. Restarting
the service preserves outstanding analysis and recovery obligations.

An open incident keeps its original captures in the outbox, also when the archive has them, until the analysis has
read them for its last revision. So an outbox with open incidents doesn't become empty. It gives them up earlier when
it is about half full.

The collector also saves its last answer about each incident, as long as the incident is open and for two days after that.
The answers take at most 32 MiB and at most a sixteenth of the journal. If there is no room for all of them, those about
ended incidents go first, and the next answer about the incident says that an earlier one couldn't be kept.

An incident links to its first and its latest capture. If the saved answer rests on another one, or if an original is gone,
the new answer starts from the saved one. It keeps who took part, their SQL and their waits, and names the earlier analysis
in `earlier`. If an original is gone, or if the analysis had no room for it, the new answer says so in its limits. A new proof that contradicts the earlier one confirms
neither, and both stay named. To repeat the analysis elsewhere with the same result, give it the answer that `earlier`
names. The metric `culprit_collector_synthesis_lost_incident_answers_total` counts analyses whose answer couldn't be saved.

An answer is put together from parts: the poll that opened the incident, the server's answers about the chain, a report,
the answers to later questions, the log, the query history and the polls since then. Each part rests on captures of its
own. A capture can be unusable: it contradicts itself or belongs to something else, this version doesn't know its form, or
it is too large. That costs only the part that rests on it. The answer names this part and says why it's missing.
The same goes for a capture that is there and that the analysis had no room for. Then the answer says exactly that, and not
that the capture is damaged or that nobody read it.
Everything else stays, above all who is responsible. Only an error of the store, such as a locked file, ends the analysis,
and then it is tried again.

What an earlier answer established stays when nobody can read the original any more, because its file is gone or damaged
or because this version doesn't know its form. It was judged while the original could be read. It's different if the
original is still the one that was read then, and what it says can't be right. Then the new answer takes over nobody who is
named because of it, and says everything else again from what is still there.

The journal and the archive keep every step of an incident. A step is analyzed only if it says something that a reader
doesn't know yet. For example, a question that is tried again while the server is still too busy says nothing new. If one
sample changes several incidents, only those with news get a new answer. If none of them has any, the event
`synthesis-without-news` names the step, and `culprit_collector_synthesis_captures_without_news_total` counts it.
The first step and the end of an incident are always analyzed. So is a step after one whose analysis failed, was lost or
was set aside by the delivery to the warehouse.

The log names the incident and each broken rule in `refused`, and
`culprit_collector_synthesis_incidents_without_a_part_total` counts the incidents. If the analysis of a whole sample
fails, the event `synthesis-error` names its rule.

An analysis judges one sample and reads other captures beside it: those that its incidents link to, the catalog and the
points to compare with. The same rule applies to each of them, also if no incident refers to it, and also if only the entry
that the queue keeps about it is broken. It doesn't matter whether that shows when the capture is chosen, when it's read or
when it's interpreted: the analysis is made again without it. The log names each one in `refused_captures` with its rule,
and `culprit_collector_synthesis_refused_captures_total` counts them. If the analysis is interrupted, the next try goes
without the same ones. If the sample itself can't be used, its analysis fails.

One analysis reads at most 16 captures beside its sample, and at most 100,000 rows and 64 MiB. Those that the incidents
link to come first, then the points to compare with, then the catalogs, and the reads of the machines below the server
last. Whatever doesn't fit any more is named, up to 48 captures. Nothing is broken then, so neither the log nor the metric
counts it.

An active investigation keeps its original connection receipt in the local journal until its last
dependent input retires. The receipt counts against the outbox byte limit. A restart can use it to
verify the connection and the exact archived capture before a follow-up. If the journal is lost,
recovery can restore the evidence, but it cannot grant permission to run that follow-up. The incident says once that
the proof of the connection is missing, and nobody tries to ask. When a later poll sees the same again, its sample has
the proof, and the collector asks about that one.

Incomplete captures do not advance native coverage. The archive gets a record of each failed read, together with what
the read had fetched until then. After that the attempt leaves the outbox and its slot is free. Two kinds of capture stay
and count toward the quota: a read whose end nobody has confirmed, until its hold ends, and a quarantined capture, until
you discard it.

Inspect recorded client work for one local attempt with
`culprit collect outbox overhead /path/to/outbox <observation-id>` (`--json` returns the same typed report).
The SDK exposes `culprit_workspace::inspect_source_overhead(directory, observation_id)`. This read-only path uses
only the bounded manifest and local journal, so it works while the collector retains its owner lock. It does not
load result streams, discover credentials, contact the database or verify archive publication. Failed descriptions
can have no engine identity; unfinished query totals remain unknown. The report withholds SQL previews and retains
template SHA values, exact decoded rows/charged bytes, client timings and failure/cancellation accounting.
An allocated attempt without an initial manifest has no report yet. Local inspection never promotes an incomplete
attempt, clears native debt or authorizes publication.

The existing authorized local `analyze_capture` tool also accepts `analysis: "source_overhead"`.
It reads only the bounded manifest and original journal association, checked before and after inspection.
This metadata route supports successful and failed attempts without requiring Ready state, source identity,
confirmed native shutdown or result files. Those requirements remain mandatory for native-row analyses.
Provisional attempts are explicitly incomplete and direct-inspection-only; a missing initial manifest returns
an unavailable result without inventing a clock or measured zero.

Sealed successful and terminal failed metadata can be attached through the existing saved-scan intake:
`culprit scan CONNECTION --evidence-outbox DIRECTORY --source-overhead-capture OBSERVATION`.
An embedding application selects `ScanAttachment::SOURCE_OVERHEAD` with `Workspace::capture_local_scan`.
It authenticates the resulting `LocalCaptureScan::request` through the local reader, then passes that result to
`LocalCaptureScan::attach`.
The scan's native owner settles before attachment. Saved reports reanalyze only the sanitized original summary,
retain up to 32 independent capture revisions, refuse conflicting copies and expose any imported overflow.
The consistency fingerprint detects changed saved bodies; it supplies no native scope or cost authority.
The app's existing report reads show this history in a folded Health disclosure without collector credentials or
an Outbox reader. A shared report keeps it unchanged.
These historical observations never describe the current scan's acquisition or establish a current DB/member join.
Normal Provider scans and connection tests now carry their own current acquisition observation. The observation
starts before authentication and the deferred native factory, follows the existing source gate and admission
journal, and keeps the original call result separate from actual source settlement. Saved scans retain this input
for source-free reanalysis; failed attempts return the same typed projection directly. This is not an Outbox
capture, seal or proof of a current database identity. A shared report keeps it unchanged.

CLI scan/doctor/connection-test output, MCP `scan`, the app scan failure view, connection tests and the existing
Health disclosure use the same pure projection. Historical attachments remain separate. Reader query admissions,
setup and connection phases retain their original owners and counts; durations from overlapping readers are not
added. SQL previews are withheld. Unhooked enrichment/cancellation accounting and SQLite direct statements keep
coverage partial, so their recorded counts cannot be presented as a complete total. These observations authorize
no native cost qualification and do not change source SQL, connection counts or budgets.

Embedding factories receive the reader-metrics-only `ProviderReadContext` and explicitly declare
`ProviderConstructionPolicy::DeferredNativeWork` for this route. An unverified/eager factory is refused before
invocation. The caller allocates `Workspace::begin_provider_read`, moves its one operation capability into the
normal scan/probe call and finalizes the returned `ProviderCall` with the same outer observer. Only the existing
engine `SourceOperation` supplies settlement; provider reader metrics cannot clear source debt.

Terminal failure sealing authenticates only finished manifest bytes. It leaves failure status, native cancellation
debt, Ready/publication checks and retirement rules unchanged. The writer cannot reopen a finished revision;
a later attempt receives a new capture identity. Inspection never retries a manifest or journal change.

For a committed capture, use the same report through its archive:

```sh
culprit collect evidence analyze --config archive.json --range "$CULPRIT_CAPTURE_RANGE" \
  --analysis source-overhead --json
```

This path authenticates the capture manifest and warehouse publication without reading native result rows,
membership proofs or SQL/plan recovery payloads. Original source-query totals remain separate from the bounded
per-template task list and archive I/O. Human output shows the five templates with the most client elapsed time;
JSON retains every recorded template. Client elapsed time includes transport and decoding; it does not measure
database CPU, physical I/O, memory grants or database execution time. The archive path covers complete committed
captures; use local inspection for failed or unsettled attempts.

Where the SQL Server reader already acquires and rechecks native source authority, those same queries also retain
its own session counters. A confirmed, generation-bound pair reports integer CPU milliseconds, native read counts,
buffer-pool dirty marks and the two sampled session-memory gauges. Dirty marks are not completed storage writes;
session memory is neither an execution grant nor a peak. The interval excludes work before the first observation,
the remainder of the final boundary batch and cleanup, so it does not measure the whole capture or each template.
Missing, changed or interrupted authority observations withhold measurements without issuing replacement SQL.
Query Store uses its own acquisition owner for this comparison. Sources without a matching pair remain unknown.
These observations do not qualify
production cost or authorize another source read. Original session/source authority stays in private authenticated
metadata; the shared report and warehouse publication expose one numerical summary and an opaque proof reference.

## Tables and analytical reads

The generated contract has 13 original-evidence tables, three derived-diagnosis tables and one completion table:

| Tables | Evidence |
|---|---|
| `CulpritQueryRuntimeV1`, `CulpritQueryWaitsV1` | Native intervals and source-declared dimensions; optional query/plan references, exact counts and explicit metric units |
| `CulpritQueryDefinitionsV1`, `CulpritPlanDefinitionsV1` | Versioned native definitions and bounded payload references |
| `CulpritResourceSamplesV2`, `CulpritWaitCountersV1` | Database/resource scope, aggregation, reset evidence and unknown values |
| `CulpritActivityV1` | Native session/request generations, statement identities, wait targets and available wait-owner references in one authenticated activity row |
| `CulpritDeadlocksV1` | The ID of the deadlock in `EventPosition`, which is the same in the app and in an imported file, its time, and the graph with every session, lock and statement. The statements are whole up to 128 KB for the graph. In a larger one each keeps its first kilobyte, its length and its digest, and the recovery files have the rest |
| `CulpritOperationalV1`, `CulpritReplicationV1` | Typed operational facts, including diagnostic revisions that reference original native evidence; native counters and replication observations |
| `CulpritSettingsV1`, `CulpritTuningV1`, `CulpritObjectsV1` | Settings, tuning state and object/catalog facts with per-source coverage |
| `CulpritIncidentsV1`, `CulpritFindingsV1`, `CulpritChangesV1` | Synthesized developer explanations, original input references, independent output coverage and analysis provenance |
| `CulpritPublishedRangesV1` | Exact capture completion, batch membership, coverage, original source-query totals and source-read metrics |

Diagnostic working-set checkpoints are recovery-only. They have no analytical table. Multiple logical
datasets deliberately share a typed physical table; `Dataset`, native source and fact kind identify their meaning.

Every capture declares its subject through `CollectionTarget`: a database, or a native instance, pool, cluster or
node with an explicit namespace and identity. The connection used to read a subject does not establish its scope.
Analytical rows and completion records carry its hashed `ResourceId` and typed `ResourceKind`; private identity
details remain in recovery. These fields are included in exact readback verification. Native readers must establish
their own subject; the shared contract does not make an unsupported scope available in a provider.

Resource metrics preserve their own measured scope and capacity denominator separately. For example, a database's
memory consumption can be relative to a pool limit without describing the pool's consumption. The prepared
`Metrics` array adds `describes_subject` so shared context collected alongside database metrics cannot be charged to
that database. This flag establishes measurement scope, not a causal link to any query. Query ownership and cause
require their own native evidence; a high resource value or a concurrent query alone establishes neither.

Activity rows retain `WaitResources`: source-local native identities observed with the waiting
request. SQL Server distinguishes in-memory page latches from page-I/O waits and preserves `wait_resource`.
MySQL and MariaDB preserve the requested native lock ID with its storage engine; the ID's internal format is never
parsed, and locked key contents are not collected. Live and background collection use the same native decoders.
These references are included in exact analytical readback. An empty list means that no targets were identified,
not that there was no contention.

These fields do not apply blocked/running thresholds before baseline persistence. Page-to-object/index enrichment
and identification of an owning statement require separate evidence. A wait target, a concurrent writer, or the
current/last statement of a blocking session does not by itself establish the statement that acquired a resource.

PostgreSQL and YugabyteDB keep only the beginning of a long statement in their session view, up to
`track_activity_query_size` (1,024 bytes by default). A saved text that fills this room has `is_cut: true` and is
shown with an ellipsis. It can be the beginning of several statements, so compare it by the server's query ID only.

Structured JSON is stored as text so ingestion preserves nested timestamp strings, identifiers and exact counter
digits. ADX's generated analytical functions parse those fields after verification; ClickHouse retains verified
JSON text for explicit typed extraction. Optional arrays use `JSONExtractArrayRaw(ifNull(WaitResources, '[]'))` in
ClickHouse. Raw-table consumers can parse the JSON explicitly. Kusto `dynamic` ingestion can promote string values to other types; see the
[dynamic type documentation](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/dynamic).

Query the generated `...Rows` functions with explicit contract, store, resource and collection-time bounds. Apply
native measurement-time filters separately. Current activity and snapshot functions additionally require an
`asof` and positive maximum age. Complete empty observations replace prior sets; partial sources cannot clear them.
Native epoch changes replace the same logical activity source. Revisions use owner epoch and capture sequence,
not ingestion arrival order. These warehouse head rules do not resolve diagnostic episodes from a different native
epoch or population. Raw tables include unpublished and duplicated physical attempts and are not totals.

Generated semantic `...Rows` functions require both a present semantic `RecordId` and the published
`ReferencesComplete` flag before revision grouping. Physical eligibility/readback keeps unresolved rows and checks
that each row's flag matches its completion record. Nullable IDs therefore cannot collapse unrelated observations
into one revision. Original reference counts remain in the publication's `ReferenceCoverage` value.

Runtime rows expose a `Metrics` array with a typed key, unit, average and optional distribution statistics.
Filter the duration metric and its unit before calculating execution-weighted time
(`sum(Executions * duration_average) / sum(Executions)`); convert units explicitly. Missing metrics stay absent.
Wait rows retain their native time unit and exact integer or real totals; their native category is an opaque string.
Definitions retain source-owned identity qualifiers; SQL Server's context, compile time, hashes and compatibility
level remain native facts rather than mandatory columns for every engine.

Cumulative query totals use `statement-counters` facts in `CulpritOperationalV1`, with query identity, observation
time, unit-bearing totals and explicit reset evidence. Their enclosing observation is current state, with no
invented native interval or plan. A declared counter route does not grant automatic admission or supply missing
SQL definitions and application provenance. Preserve native units, unknown values, scope and reset evidence. Do not
average averages or invent deltas across an unknown reset. Analytical rows carry bounded previews, checksums,
redaction versions and native references. Large fact detail also becomes an explicit recovery reference.

For versioned Query Store captures, the existing `DefinitionPayloads` column can also contain complete
redacted SQL and Showplan XML. Values longer than the 1 KiB preview use a single gzip stream split into
ordered Base64 chunks. A reader verifies the declared lengths, redaction receipt and content digest and
charges expanded bytes to the read budget. A body that cannot fit the bounded column has an explicit
recovery-only reference. Restrict warehouse access to readers allowed to see the complete redacted
statements and plans. This representation uses the existing ADX tables, mappings and functions.

For Event Grid delivery, configure managed ingestion only for each generated `ready/<table>/` prefix in the **ready container**, with its
matching table and mapping. Apply the configured storage prefix before the generated route. Subscribe to neither
native payload/manifests nor projection indexes. Ready objects use new physical names on re-drive so an expired
notification can be retried without changing logical measurement identity. Cloud-route behavior remains a live gate.

## Identity, storage and probes

Source identities need source-specific read permissions; recovery identities need access to the chosen recovery
namespace; warehouse query identities need verification read access. Queued ADX delivery has its own ingestion
identity. Event Grid delivery instead has a staging identity with Blob access. No role needs SQL write permissions
or a cluster management role. Provisioning identities apply schemas and managed ingestion configuration separately.
For Event Grid, grant the ingestion service access to the ready container and keep the native archive private. The
runtime rejects using the same container for both.

The Kubernetes example projects its own direct-federation token with audience `api://AzureADTokenExchange`; its token
path belongs to this manifest rather than depending on the webhook's internal mount path. Token content is reread
when exchanging a refreshed assertion. Keep the workload identity pod label and configure the service account's
issuer/subject federation. See [Microsoft's workload identity documentation](https://learn.microsoft.com/en-us/azure/aks/workload-identity-overview).

Use one StatefulSet per shard, one replica, a qualified CSI filesystem and `ReadWriteOncePod`. Do not scale a shard's
replica count to add capacity. Retain the PVC on scale-down/deletion and avoid forced ownership replacement.
`ReadWriteOnce` alone can allow several pods on one node; [Kubernetes documents the distinction](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#access-modes).
Network policy/firewalls must allow only the selected SQL transport, Blob and Kusto endpoints, Entra exchange and
DNS, plus the chosen monitoring path. The examples do not install a cluster-specific network policy.

Expose `/live`, `/ready` and `/metrics` only inside the monitoring network. `/live` is process liveness and stays
independent of database/ADX availability. `/ready` answers whether the collector as a whole does its work. One late
schedule, one held group, a failed analysis or a full outbox doesn't make it 503. Do not use readiness to force a
replacement owner.

In JSON mode the service emits `service-status` on its first health check and then every five minutes.
`delivery.phase_changes` counts healthy transitions since the last report. The `committed`, `published` and
`retired` counters count entries into each phase. One range can pass through several phases. A clean shutdown
flushes any remaining counts with `health` set to null. Use `--delivery-details` on `collect service run` to
include individual successful phase changes. New failures, changed diagnoses, quarantines and recoveries
appear immediately in either mode.

`health.queues` includes the outbox charge in bytes, pending captures, archive and delivery counts and
the age of the oldest pending delivery. A failed refresh leaves the entire queue sample null. A null age
means the collector has no timestamp for pending work. Check the counts before interpreting it.

`health.resources` samples the following values. Missing observations appear as null in the event
and are omitted from `/metrics`.

| Metric | What it measures |
|---|---|
| `culprit_collector_process_resident_bytes`, `culprit_collector_process_anonymous_bytes`, `culprit_collector_process_peak_resident_bytes` | Linux process memory, including allocator pages kept for reuse. The container also accounts for file cache and kernel memory. |
| `culprit_collector_process_written_bytes_total`, `culprit_collector_process_cancelled_write_bytes_total` | Linux process write counters since launch. These include work beyond SQLite. |
| `culprit_collector_journal_bytes{owner,file}` | File lengths for the outbox, archive, delivery and fleet journals. Each has a database file and, while present, a write-ahead log. A missing log beside a known database measures zero. |
| `culprit_collector_scratch_bytes` | Sum of temporary file lengths. The collector skips the sample on an unreadable entry, a subdirectory, a symbolic link or more than 256 entries. |

The Linux collector image uses Debian's jemalloc. Two arenas limit separate pools of free memory.
A background thread returns unused pages after bursts of plan processing. The image sets
`MALLOC_CONF=narenas:2,background_thread:true,dirty_decay_ms:2000,muzzy_decay_ms:1000`.
The [decay settings](https://manpages.debian.org/bookworm/libjemalloc-dev/jemalloc.3.en.html)
control the average pace of reclamation. They do not impose a memory limit. A host installation keeps
the platform allocator. To compare the image with the system allocator, set both `LD_PRELOAD`
and `MALLOC_CONF` to empty strings in a separate test run.

For a sizing test, replay the same completed intervals, verify that coverage and plan hashes match,
and compare peak RSS, anonymous memory after the queue drains and CPU time per delivered capture.
Watch the container working set separately since it also includes memory outside the process.
Keep enough headroom for archive recovery and concurrent reads.

The body of `/ready` names every reason, also when it answers 200, and puts the ones that need somebody first.
`culprit_collector_readiness_reason{reason,blocking}` has the same reasons:

| Reason | `/ready` | Meaning |
|---|---|---|
| `starting` | 503 | The collector checks its saved state and its configuration. |
| `archive-awaited` | 503 | The collector is starting, and the archive doesn't answer. No database is watched meanwhile, because only the archive can confirm that no other collector owns them. The text names the archive and says how long the collector has waited. If it can't sign in to the archive, it says so and why. |
| `outbox-unread` | 503 | The outbox couldn't be read for 30 seconds. |
| `read-unconfirmed` | 503 | The collector only delivers, and a capture's read may still run on its server. Nobody asks that server, so an operator has to. |
| `group-needs-operator` | 503 | An earlier read of this group may still run, and the collector can't find out. |
| `database-changed` | 503 | A saved connection leads to another database than before. The collector no longer reads this one until somebody decides. The other databases go on. |
| `every-group-held` | 503 | Every group is held, so nothing can be read. |
| `reads-stopped` | 503 | A schedule is overdue, and in the time that it allows the collector neither tried a read nor decided to wait. |
| `every-read-failing` | 503 | The reads of every database fail, and none has been complete for 15 minutes. |
| `analysis-silent` | 503 | The analysis worker hasn't reported for 30 seconds. |
| `analysis-settings` | 503 | The saved analyses belong to other settings, so no analysis runs. |
| `work-broken` | 503 | Everything in one stage fails at the same place in the code. The text names the stage and the place. If the work only took longer than it may, no code is wrong but this machine is too slow for it. The text says so instead, and what helps. Nothing is given up. See [what only fails](#what-ends-the-collector-and-what-only-fails). |
| `group-held` | 200 | An earlier read of this group may still run. The other groups go on, and the hold is likely to end by itself. |
| `reads-failing` | 200 | The reads of some databases fail. The text says how many and since when. |
| `reads-late` | 200 | Some schedules are overdue, but the collector is still running: it reads other databases, or it waits until a read is allowed again. |
| `database-unread` | 200 | Something of this database hasn't been read for longer than its schedules allow. The text says what, for how long and why, and whether a new incident would go unnoticed because of it. |
| `list-too-long` | 200 | A list of what a schema has, such as its tables or indexes, didn't fit into one read. No check judges a part of it. The text names the list and says how far the read came. See [large lists](#captures-that-reach-their-limit-of-rows-or-bytes). |
| `outbox-full` | 200 | The outbox has reached a limit, so reads wait for room. |
| `archive-silent` | 200 | The archive doesn't answer, or the collector can't sign in to it. The text says which of the two, and why the sign-in failed. Reads go on while the outbox has room. |
| `warehouse-sign-in` | 200 | The collector can't sign in to the warehouse, so nothing is sent. The text says why. Reads and the archive go on. |
| `columns-missing` | 200 | The warehouse lacks a table or a column that delivery writes, or the ClickHouse user has no right on that table, or a column has another type, so nothing is sent. The text names them. Reads and the archive go on. Delivery asks again after at most five minutes, so add them or grant the right, and leave the collector running. It also asks when the warehouse refuses to take rows while the collector runs, at most every five minutes. |
| `columns-unverified` | 200 | The warehouse hasn't answered yet which tables and columns it has, so nothing is sent. The text says why. Reads and the archive go on. Delivery asks again after at most five minutes and starts by itself. |
| `delivery-behind` | 200 | At least 5,000 archived captures aren't in the warehouse yet. The text names the warehouse. The archive keeps them and takes new ones, so nothing is lost while it has storage. |
| `delivery-set-aside` | 200 | Delivery has given up archived captures, and it doesn't come back to them by itself. The text gives their number and the command that sends them again. |
| `archive-behind` | 200 | The oldest finished capture has waited for the archive for more than ten minutes. A failed step is tried again after at most five, so it failed more than once or the archive is too slow. |
| `diagnosis-returning` | 200 | The last diagnosis of some databases, or some of their captures, is only in the archive and is on its way back. The text counts them. They are read, and their new captures wait for their diagnosis. |
| `diagnosis-stale` | 200 | An analysis starts over again and again, and the later captures of its database wait. |
| `incident-not-followed` | 200 | An incident couldn't take a sample within the last hour, because its step breaks a rule of Culprit. The text names the connection, the kind of incident and the rule. See [what a sample can lack](#overdue-and-failing-reads). |
| `incident-without-room` | 200 | Within the last hour the open incidents of a database took all the room that they may, so an incident couldn't open or stayed as it was. The text names the connection and the kind of incident. See [what a sample can lack](#overdue-and-failing-reads). |
| `incident-forgotten` | 200 | Within the last hour the saved incidents of a database had no room left, and one had to go while the server was being asked about it. The text names the connection and the kind of incident. See [what a sample can lack](#overdue-and-failing-reads). |
| `server-forgotten` | 200 | Within the last hour more servers had one database than the collector can remember, so it forgot what the last polls of one of them had seen. The text names the connection. See [what a sample can lack](#overdue-and-failing-reads). |
| `analysis-failed` | 200 | Analyses have failed. |
| `analysis-waits` | 200 | Analysis waits for room in the outbox, or its last turn reached a limit. |
| `work-failing` | 200 | Single pieces of a stage failed. The text says how many are tried again, how many were given up within a day, and names one of them with its place in the code. |
| `restarts-often` | 200 | The collector has started four times or more within an hour. The text says how its last run ended. |

`list-too-long` has one line for each list, up to 20 of them, until a read has the whole list.
`culprit_collector_schedule_native_coverage` has the state `partial` for all of them.

`database-unread` has one line for each database, up to 20 of them. It only tells what is missing and never makes the
collector unready. A database that lacks several things is there once, with the worst of them, and the worst come first:

| Missing | Named after | Meaning |
|---|---|---|
| `everything` | 15 minutes, or longer if its reads are less frequent | Nothing was read from the database. |
| `diagnoses` | Three polls in a row | The polls are answered, but nothing of the last ones could be used. So the open incidents of this database stand still, and no new one opens. The text says since when. The first poll that can be used again ends this. |
| `incidents` | The silence that the schedule allows | The read that looks for incidents hasn't shown anything, although it was tried. The other reads may all be complete. A database that is held has the reason of its group instead. |
| `sources` | The silence that the schedule allows | The complete reads have had nothing from these sources, because the server has more for them than one statement may go over, or answers too slowly. The other sources are there. ClickHouse's logs ask for a shorter time first, see [how much of a log one statement goes over](providers/clickhouse.md#limits-and-evidence). |

These are the reasons, and the last column says what makes the collector unready:

| Reason | Meaning | 503 |
|---|---|---|
| `busy` | The server or its pool is at the limit for reads, so the collector waits on purpose. | Never |
| `load-unknown` | Nobody can tell how busy the server is, so the collector waits as well. | `every-read-failing`, if no database can be read |
| `room` | The outbox is full. | Never |
| `refused` | The login lacks a right, or the server has another release or setting than the read needs. The text names it. | `every-read-failing`, if no database can be read |
| `denied`, `unreachable`, `unavailable`, `late`, `failed` | The last read met this. With `unavailable` the server answers, but says that this database can't be used now. | `every-read-failing`, if no database can be read |
| `no-connection` | The server didn't accept a connection within the time limit of a login: it can't be reached, or it is too busy or too full. The text says when the collector last tried. | `every-read-failing`, if no database can be read |
| `too-much`, `too-slow` | The server has more for this than one statement may go over, or answers it too slowly. | `every-read-failing`, if no database can be read |
| `rule`, `damaged` | Each poll breaks a rule of Culprit, or its capture is damaged. The text names the rule, so please report it. | Never |
| `clock` | The server's clock went back. The incidents go on once it has caught up. | Never |
| `history` | The archive lacks earlier samples that the polls continue. | Never |
| `held` | An earlier read may still run on the server. | `group-needs-operator` or `every-group-held` |
| `changed` | The connection leads to another database than before. | `database-changed` |
| `unusable` | The saved connection has to be corrected. | Never |
| `unknown` | The collector knows no reason. | `reads-stopped`, if it reads nothing at all |

A database that waits for its last diagnosis is read all the same, so it isn't in this list. `diagnosis-returning` counts
those. A read that is allowed again only later, as the server's last answer said, doesn't count as missing.
`culprit_collector_database_unread_seconds{connection,target,missing,incidents_unseen,reason}` has every such database,
without the limit of 20. The time counts from the last answer about what is missing, or from the start of the collector if
there was none since. An alert on `incidents_unseen="true"` finds every database where a new incident could go unnoticed.

### What ends the collector, and what only fails

While it runs, only three things end the service:

- Another collector has taken over the archive or the state directory.
- The outbox or a journal in the state directory can't be read or written, for example because its disk is full.
- Work may still run on a database server, and nothing can keep the next read away from it.

A start also ends with the first error of the configuration or of the saved state, and a run with `--max-work` ends with
any error. Everything else costs only the piece of work that it happened to. The collector keeps the piece with the
reason, tries it again after one, two, four and then every eight minutes, and gives it up after some tries. It remembers
this in its state directory, so a restart doesn't begin with the piece that failed.

| Stage | One piece | Given up after |
|---|---|---|
| `restore` | what the archive gives back beside the reads: the last diagnosis of one database, or one sample | 2 tries. The database then goes on without it, and without its last diagnosis it begins a new history. |
| `archive` | one sample on its way to the archive | 4 tries. The outbox keeps it for an operator. |
| `eviction` | one archived sample on its way out of the outbox | 6 tries. The outbox keeps it for an operator. |
| `delivery` | one range on its way to the warehouse | 6 tries. The archive keeps it, and `culprit collect service send-again` sends it again. |
| `analysis` | the findings of one sample | 4 tries. The sample stays in the archive without findings. |
| `hours` | what one hour of statements changes in the incidents | 6 tries. The incidents stay as they were. |
| `later-reads` | what one later read of a query history says about earlier incidents | 6 tries. The incidents keep what they say. |
| `questions` | one question about an incident, also when its answer is damaged or fits something else | 6 tries. The incident says that Culprit couldn't get an answer. |
| `asked-questions` | one question that waits for its read or was answered | 6 tries. It leaves the queue, and the incident says so. |
| `search` | the search for questions | never |
| `upkeep` | what answered questions leave behind, or the end of the incidents of one database or server that nobody reads any more | never |
| `schedule` | the choice of the next read | never |
| `synthesis` | the analysis of one sample that didn't end within 30 seconds, with the place `synthesis.out_of_time` | 6 tries. The sample stays in the archive without an analysis, and a report about that time counts it. |
| `health` | the state that `/ready` and `/metrics` show | never |

When three different pieces of a stage fail one after the other at the same place in the code, not the pieces are broken
but the stage. If the collector knows their connections, these have to be three different ones too, or all of them if it
reads fewer. Then nothing is given up, `/ready` answers 503 with `work-broken`, and one try after at most nine minutes
shows whether it works again. The reads go on. Tries during that time don't count for the piece.

The stage `analysis` also tests itself, because the later samples of a database wait behind the one that failed. After
four tries the collector ends the sample without findings. If that can be saved, the sample was at fault and not the stage:
it is given up, and later samples that fail at the same place get their own four tries. If it can't, all samples stay. A
sample without findings is a gap, not a good one: no incident ends or opens with it.

The log has the event `work-failed` for the first failure of a piece and once more when it is given up, with the stage,
the piece, the place in the code and, for a sample, its connection and when it was read.
`culprit_collector_work_resting{stage}` counts the pieces that are tried again,
`culprit_collector_work_given_up_total{stage}` the ones that were given up since the state directory exists, and
`culprit_collector_work_broken{stage}` is 1 while a stage is broken.

`culprit_collector_starts_within_an_hour` counts the starts of the service. `culprit_collector_last_end{reason}` says how
the run before this one ended:

| Reason | Meaning |
|---|---|
| `stopped` | It was stopped from outside. |
| `owner-lost` | Another collector had taken over. |
| `journal-broken` | It couldn't record its work any more. |
| `work-unconfirmed` | Nobody could say any more which reads still ran on a server. |
| `start-unfinished` | It ended before it was ready. |
| `unknown` | It left no reason, as when the process is killed or needs too much memory. |

Both come from the state directory. Without a volume for it, each start looks like the first one.

### Overdue and failing reads

A schedule is overdue when it had no attempt for twice its interval plus its jitter and its time limit. A failed
attempt counts. A rest after a failure or on a busy server, a wait for room in the outbox and a hold don't count against
it.

The reads of a database fail when at least one failed and none has been complete for longer than its most frequent
schedule allows, counted in the same way. One refused read, for example of an optional catalog, doesn't count as long as
another read of the same database is complete. A busy server, history that isn't ready yet and a full outbox don't count
either. The log names each failed read and its cause.

On restart, a failed schedule can still be waiting for its saved retry. It can become overdue only after that retry was
allowed. The saved delay does not count as an attempt or a successful observation, so
`culprit_collector_schedule_overdue` can already be 1: that metric counts from the last complete read.

Monitor both outbox limits. Subtract `culprit_collector_outbox_captures` and
`culprit_collector_outbox_connection_controls_pending` from `culprit_collector_outbox_limit_captures`
to get free slots. A read starts only when its connection receipt, one diagnosis and one analysis fit beside it.
Diagnoses and analyses are written one after the other, so that is enough for any number of waiting samples.
Any read except an activity or deadlock poll also leaves room for one more poll, so it is the first to wait. It
goes on as soon as the archive frees room. With the default read budget a poll needs four free slots and 126 MiB,
and any other read six slots and 191 MiB, plus 4 MiB for each connection with a sample that waits for its diagnosis.
The shipped configuration lets a list of MySQL's or MariaDB's tables or indexes be twice as large, so that read needs 255
MiB. When less is free, check archive failures and pinned evidence.
A damaged capture stays in the outbox until somebody [discards it](#overdue-and-failing-reads). It must not be what stops
the reads, so the collector doesn't start with limits that are too low for a scheduled read beside one capture of the
same size. With the default read budget it needs at least seven captures and 255 MiB, and with the shipped configuration
383 MiB if it reads MySQL or MariaDB. The message names the least that is enough.
To change `limits`, edit the configuration and restart the collector. An existing outbox takes the new values. The
collector refuses lower ones only while the outbox holds more than they allow, or while they leave no room to finish
the diagnoses that its samples wait for. It names what the outbox holds or needs.
A full outbox does not stop the collector. Work that finds no room waits until a capture is archived, and the service
reports the event `outbox-full` with the limit that ran out: `captures-full` or `bytes-full`. There is no third limit.
Whatever the outbox keeps about its captures counts towards its bytes.

Analyses also read captures that were saved before their own, for example yesterday's tables and indexes. For each
database the outbox keeps the newest two of every kind, up to 64 kinds, so no database can push out what another one
needs. If analyses are behind, it also keeps what each waiting one compares with, so a setting that changed in between
is still reported. Of the query history, which is much larger, it keeps only the newest one, because the compile counters
name their statements without the texts. Of the reads of YugabyteDB's nodes, it also keeps the one closest to the
beginning of each open incident, and the one closest to each sample that waits for its diagnosis. So an incident that is
diagnosed late still says what the nodes had left when it began. That is up to 32 reads for each database, and if there
are more, the ones for the oldest beginnings leave. Together they all may hold a quarter of `limits`, in captures and in
bytes. Beyond that, or when the outbox comes near its limits, the query histories leave first, then older versions, then
those of databases that nobody has collected for two days, then the largest kind of the database that holds the most, and
last what an incident needs. No new capture waits for them as long as the archive answers. If one had to leave that an analysis would have read, the
analysis gives the reason `catalog-dropped`. If a database has none of a kind any more, the service reports the event
`outbox-context-dropped` with the number of missing kinds for each connection, and
`culprit_collector_outbox_dropped_context{connection}` has the same number until the next one is saved. If that
goes on, raise `limits`.

Tables, columns, indexes and keys are captured one after the other, and somebody can change a table in between. On SQL
Server, PostgreSQL and YugabyteDB each table has a number, so an analysis notices one that got another name, one that was
created again under the same name, and a new one whose columns weren't captured yet. SQL Server also says when a table was
changed last, so there it notices a dropped table and another index or column, too. The analysis says nothing about these
tables until all captures agree about them again, and gives the reason `changed-catalog-subject`. All other tables are
judged as usual. The other engines have no such numbers, so Culprit can't notice it there.

Each check is published with the capture that brings its evidence. The tables, indexes, constraints and settings beside
it explain what the checks find. A check that is only about them, such as `unused-index` or `config`, waits for the
capture that has them. So an activity poll doesn't publish the same constraint again every minute.

An index counts as unused after seven days without a read. A server forgets its counters when it restarts, so the
collector adds the days up. With each capture of the indexes it saves for how long nobody has read them. The time between
two captures counts only if the counters ran all the time, and only for an index that has the same ID and the same
definition in both. What happens around a restart isn't known, so that time is left out and the days before it stay. This
is kept for the 100 largest unread indexes of a database and needs less than 50 KB. The captures of MySQL don't say yet
how often an index is read, and their analyses say so.

`overlapping-index` reports an index that is hardly read, while another one with the same first column does its work. It
needs a week of reads, too. PostgreSQL and YugabyteDB don't say how old an index is, so the first capture that has it is
the proof that it was there. The collector keeps that for 100 more indexes, the largest ones, and the check leaves the
others open.

Each node of YugabyteDB counts for itself how often it read an index, and a capture has the counts of the node that
answered. The capture also names the other nodes. The analysis adds up what all of them counted, and an index is
unused only if none of them read it for seven days. If no capture of the last week came from one of the nodes, nobody
knows what that node read. Then the analysis names the node and doesn't judge. So the collector needs one address that
leads to all nodes in turn, such as a load balancer's. Connections with the addresses of single nodes don't help:
Culprit takes them for different databases and doesn't add up their counts. A node that has left the cluster still
counts for a week. The size of an index isn't read, because each one is a question to the master, and a colocated
database never answers it. A finding says nothing about the size then.

A published finding has a `CaseId` beside its `FindingId`. The finding ID can hold the ID that a source gave a query, and
that changes when the source forgets the query and records it again. The case ID is made of the database, the subject and
the trouble, and a query counts there as its statement. So it stays the same in every hour, severity, language and
version, for as long as the trouble is the same. How much of the recorded work a statement did is one trouble, whichever
kind of work stands out in an hour. `SubjectId` names only the subject. Two checks that report the same table share it.

After a start, the diagnoses and samples that come back from the archive need room as well. If there is too little, the
collector archives and diagnoses what it holds and takes back the rest as room gets free. Its reads leave the room for
one such sample. A sample that is too large even for an empty outbox stays in the archive, and the service reports the event
`diagnosis-refused`.
Its `unconfirmed` field counts the captures that the archive can't free: their database work was never confirmed to
have stopped. The event `outbox-unconfirmed` gives the same count as soon as there is one, also when the outbox is
not full. If the collector can't confirm the end itself, check the server and acknowledge each of them with the command
in the [guide](guide.md#collect-native-telemetry-to-files).
`collect fleet` says when it starts what earlier runs left. It reports the event `captures-held` once for each
connection that has such captures, with the number of `quarantined` and `unconfirmed` ones, and then collects as usual.

An archive that doesn't answer does not stop the collector either. Reads go on for as long as the outbox has room, and a
database waits with its diagnoses only when the next one needs evidence from the archive. In a test with five databases
and 115 schedules, the default of 8,192 captures lasted 95 minutes and took about 111 MiB. A new outbox also has 1 GiB,
which is 128 KiB for each of the 8,192 captures. Whichever limit is reached first counts, so larger captures shorten
that time. The event `outbox-full` says which one it was. The service reports the event `archive-unreachable` with the
seconds so far, again every ten minutes, and `archive-reachable` at the next answer.
`culprit_collector_archive_silent_seconds` is 0 while the archive answers. At a start without the archive the collector
reads no database, because only the archive can confirm that no other collector owns them. It stays up, tries again
every five seconds, reports the event with `collecting` set to `false` and the name of the `archive`, and `/ready` gives
the reason `archive-awaited`. An archive that takes a request and says nothing for 30 seconds doesn't answer, and neither
does one whose container doesn't exist.

`culprit_collector_archive_root_bytes` is the size of `recovery.json`, the one object that every commit writes again. It
grows with the number of databases and with what the warehouse doesn't have yet, but not with the incidents that the
archive has seen: those are in the objects of `original-groups/`. The archive takes no more commits at 8 MiB.

A failed sign-in to the archive or to the warehouse has the same effect as a store that doesn't answer: nothing ends,
and the collector tries again. The log and `/ready` name the reason, and the event `archive-unreachable` has it as
`sign_in`. An outage of the identity service ends by itself. Something that is wrong for good, for example a missing
token file, stays there until somebody corrects it. A store that refuses the credentials of the collector (HTTP 401 or 403)
counts as a failed sign-in as well.

A sample that can't be diagnosed doesn't hold back the next one. Its diagnosis ends without an answer, the sample stays
in the archive, and the service reports the event `diagnosis-refused` with the connection and the reason, once a day at
most for each of them. `culprit_collector_diagnosis_refused_total{connection,reason}` counts these samples. `collect
fleet` has no metrics. It reports the same event, and `samples` in it is the count so far.

- `clock-went-back`: the server's clock is behind the last sample, for example after a failover. The sample opens and
  extends no incident. Ongoing blocking and long-running sessions still end as soon as a complete sample no longer shows
  them, and waits for a page after 15 quiet minutes. Other incidents go on once the clock has caught up. An incident that such a sample shows for the first time
  isn't recorded; if a later sample still shows it, it starts there.
- `history-missing`: the archive answers, but an object that the diagnosis needs is gone, too large or doesn't match its
  digest. Incidents that need it become uncertain, or are left out when nothing else is known about them, and a question
  about it ends without an answer. Everything else in the sample is diagnosed. An answer that comes when no incident of
  its database is saved any more has this reason too, because nobody is left who asked. An archive that had checked the
  lost object before still accepts later diagnoses that carry it on unchanged. It accepts nothing new that refers to it.
- `capture-quarantined`: a file of the capture is damaged, so nobody can diagnose it. It stays in the outbox in
  quarantine, and nobody reads it again. No incident changes, and the next capture is diagnosed. If it was the answer to
  a question, this counts as a failed try. The incident says so, and the collector
  [asks again](#what-ends-the-collector-and-what-only-fails). The event names the rule of the quarantine in `rule`.
- `answer-does-not-fit`: a read answered a question, but the answer no longer fits the record that the question was asked
  about, which is a fault in Culprit. Nothing of the answer is used, and this counts as a failed try too. The event names
  the broken rule in `rule`.
- The name of a question, for example `mssql.current-execution-profile`: the collector couldn't plan this follow-up for
  an incident of the sample. Everything else in the sample is diagnosed, the incident keeps the answers that it has, and
  its other questions are asked. The event names the broken rule in `rule`.
- `incident-not-planned`: the collector couldn't plan the next step of one incident, or couldn't save why it doesn't ask
  a question. The incident keeps what was found, its history says why the follow-up is missing, and the next poll plans
  it anew. If the reason itself couldn't be saved, the history says nothing about it, and the collector tries again in
  the next round. Everything else in the sample is diagnosed. The event names the broken rule in `rule` and the newest
  incident that it hit in `incident`. All incidents of one database that break the same rule are one event a day, and
  `samples` counts the samples that they were in, and each try to save a reason.
  A question that is saved already, or its result, can break a rule too. Then this question ends and the event names the
  rule. The event also reports an incident that couldn't save what became of a read. If that read failed, its server gets no
  other read until the collector's own record, or the server, says that this one has ended. Other servers go on.
  A rule that begins with `investigation.answer` says that a read brought something else than what was asked for, which
  is a fault in Culprit. The capture goes to quarantine for an operator, and the server waits as after a lost read. For
  the question this is a failed try, and the collector asks again.
- `incident-not-followed`: the sample couldn't open one incident, or couldn't bring an open one up to date, which is a
  fault in Culprit. An open incident stays as it was. Everything else in the sample is diagnosed, and the next sample
  tries again. The event names the broken rule in `rule`, the newest incident that it hit in `incident` and what opens
  such an incident in `opened_by`. After three samples in a row [nobody follows it any more](#overdue-and-failing-reads).
- `incident-without-room`: the open incidents of a database take all the room that they may, so the sample couldn't open
  one incident, or couldn't bring an open one up to date. Nothing is wrong with this incident, and no open one ends for
  it. An open incident stays as it was, and every later sample tries again. The event names the newest incident that it
  hit in `incident` and what opens such an incident in `opened_by`.
- `incident-forgotten`: the saved incidents of a database had no room left, and an incident had to go while the server was
  being asked about it. Nobody uses that answer. What was found before stays in the archive. Incidents that are over or
  uncertain go first, so this only happens when none of those is left. The event names the newest such incident in
  `incident` and what opens such an incident in `opened_by`, and `samples` counts all of them.
- `server-forgotten`: more servers have this database than the collector can remember. It keeps what the last polls saw
  for each server, for up to 64 servers of one database and 384 KiB in all. Then the server that was silent for longest
  goes. This is named only if it was polled within the last 15 minutes. An incident there that takes two polls to tell can
  open late or end late. A server that nobody has polled for 25 hours leaves without a word.
- Any other reason is the rule that the sample broke.

A question or a diagnosis can need a sample that has left the outbox. The collector then reads it from the archive. Of a
Query Store hour it takes back only the rows that can start an incident, so the size of the hour doesn't matter. If the
sample can't be used, the question isn't asked, the diagnosis is made without it, and everything else goes on. The
service reports the event `evidence-unusable` once for each sample, with the connection, the operation, the capture with
its owner epoch and sequence, and the reason. `culprit_collector_evidence_unusable_total{connection,reason}` counts these
samples since the start.

- `missing-capture`: the archive doesn't have the sample, and neither does the outbox, or the outbox has only a
  quarantined copy.
  The collector looks for it again later.
- `oversized-item`: the sample takes more than the 4 MiB that the outbox takes back at once. The message has its size and
  the limit. The collector doesn't read it again before the next start.
- `damaged-capture`: the archive has something else than the collector wrote, or a part of the sample is gone. This one
  isn't read again either.

The collector remembers the last 256 samples of the last two kinds. After that many others it looks at one again.

The outbox keeps some samples for as long as their incident lasts. If the archive has lost such a sample by the time it
could leave, or has another range in its place, the outbox has the only copy. It stays there as a quarantined capture with the rule
`delivery.archive.only_copy`. The event `capture-quarantined` names it, as it does for a capture that the archive
couldn't take. `culprit collect outbox discard` deletes it for good, so copy its folder `captures/OBSERVATION` first if
you need the data. An archive that doesn't answer never leads there.

An uncertain incident from before a restart never ends by itself if the server doesn't say when it started. When the
saved state of a database is full (4 MiB), the oldest quarter of its uncertain incidents leaves it. They stay uncertain
in the archive.
One that the server is being asked about stays until no other can go. Then the oldest of these leaves too, and the
collector says so with the reason `incident-forgotten`, because nobody uses the answer.

An open incident never leaves the saved state for another one. If the open incidents take all the room, a sample saves
what it can: first every end of an incident and every state that got smaller, then what the open incidents grew by, then
the new incidents, the worst first. Whatever doesn't fit is named with the reason `incident-without-room`, and the next
sample tries again. The archive names up to 32 such incidents of a sample for each kind. `samples` and
`culprit_collector_diagnosis_refused_total` count the sample once for each kind.

An incident whose steps break a rule of Culprit can't take new samples. After three samples in a row that would have
changed it, it ends as `not-followed`. A sample that has nothing to say about it doesn't count, and one that fits starts
the count again. This end doesn't mean that the trouble is over: the incident names the rule and the last sample that it
shows, and its open questions end without an answer.

If the trouble goes on, it opens a new incident. That one says in `earlier` which incident was about the same trouble, when
it was first seen and since when nobody follows it. If the new one breaks a rule too within a day, it stays open, and each
sample names it. Otherwise one cause would open and end an incident every few samples.

Something that happened in a single moment, such as a failed job, a deadlock or an error in a server's log, has the state
`happened` from the start. It was over before anybody read about it, so there is nothing to wait for, and only its
questions can still bring something. Each engine declares which of its conditions are moments. Reading the same moment
again changes nothing.

If a job of SQL Server Agent or TimescaleDB fails again within 48 hours, its incident counts that. If the job went well in
between and its last failure was at least 12 hours ago, the next failure is a new incident. The collector remembers the
first good run after a failure, because the server's own list often lacks it by then.

The incidents of a database that no connection of the collector reads any more end as `no-longer-observed`. That happens
after somebody restored the database under another ID, for example, or took it out of the collector's settings. It doesn't mean that the
trouble is over: the incident says when the trouble was last seen, and nobody knows what became of it. Its open questions end
without an answer. If the collector reads this database again and the trouble is still there, it opens a new incident.

- The collector waits for an hour first, so that somebody can still correct the settings. This hour begins anew with each
  start of the collector.
- A database that can't be reached is still read. Its incidents stay open, however long that takes.
- As long as one connection has never shown which database it leads to, no incident ends this way.

A capture in the outbox that turns out to be damaged goes into quarantine, and the event `capture-quarantined` names it
with its connection.
It stays there, because nothing else may have a copy of it. Its own diagnosis is lost, and everything that would build on
it goes on without it: a question about it isn't asked, and an incident that only this capture had recorded isn't
continued. Discard it as described below if you can do without it. Damage to the outbox's journal still stops the
collector, and the command refuses. Then start with an empty outbox directory. The archive restores the open incidents,
and only captures that it didn't have yet are lost.

Four ages show where evidence is stuck. All of them count from the end of the capture, so a capture keeps its age when it
moves on:

- `culprit_collector_outbox_oldest_pending_age_seconds`: a finished capture, until the archive has it.
  `culprit_collector_outbox_pending_captures` counts these captures.
- `culprit_collector_archive_oldest_pending_age_seconds`: the one of them that is being archived now.
- `culprit_collector_delivery_oldest_unsent_age_seconds`: an archived range that delivery knows, until it was sent
  once. When this one grows, delivery can't send.
- `culprit_collector_delivery_oldest_pending_age_seconds`: the same, until it is published. When only this one grows,
  the warehouse has the ranges and doesn't show them yet.

A range that is archived but not yet known to delivery is in none of them. Delivery finds it with its next scan of the
archive.

An empty outbox has a count of 0 and no age. An outbox that couldn't be read for 30 seconds has neither line, and the
collector isn't ready.

`culprit_collector_diagnosis_stale{moved}` is 1 while analysis can't get past a capture because its saved history keeps
changing under it. `moved` names what changed, and `culprit_collector_diagnosis_oldest_pending_age_seconds` counts
from the end of that capture. The later captures of the same database or shared resource wait behind it, and the
others go on. Both lines are absent when analysis isn't stuck in this way.

Metrics show pending/quarantined deliveries, oldest backlog age and clock skew, local quota, native debts, monitoring
gaps and per-schedule operations (`failed`, `overdue`, attempts and completions).
Each schedule also tells what its last attempt brought:

| What happened | `…_schedule_failed` | `…_schedule_stopped{…,reason}` | `…_schedule_native_coverage{…,state}` | `…_schedule_last_native_observation_age_seconds` |
|---|---|---|---|---|
| Nothing was observed since the start | 0, or 1 after a failure | absent, or the reason | absent, or `partial` | absent |
| The source was read and had nothing | 0 | absent | `empty` | since that read |
| Only a part could be read | 0 | absent | `partial` | since that read |
| The read failed | 1 | for example `invalid-page` or `timed-out` | absent, or `partial` | since the last complete read, so it grows |
| The source couldn't be read | 1 | `source-unavailable` | absent | since the last complete read, so it grows |
| The server accepted no connection, so nothing was sent | 1 | `no-connection` | absent | since the last complete read, so it grows |
| The collector wasn't ready to start the read within five seconds, so nothing was sent | 1 | `admission-expired` | absent | since the last complete read, so it grows |
| The server or its pool was busy | 1 | `pressure`, or `pressure-unavailable` when its load is unknown | absent | since the last complete read, so it grows |

`…` stands for `culprit_collector`. Not every source says how much it covers: activity polls, query history and
available deadlock reads have no coverage line. A complete read of a source that wasn't available has
`state="unavailable"`. That is no observation, and neither is a failed read. The event of a failed read in the log has
its cause and, for a busy server, the measured value and its limit. Before some hours of query history the collector
asks the archive whether it has them already. When the archive doesn't answer, the read counts as failed, with
`source-unavailable` or `timed-out`, although nobody asked the database.

A schedule that is held back on purpose names the reason too, also when it hasn't had its turn:

- `pressure`: the load of its server, its pool or its database was too high for a read, until one that was refused finds
  room. A read that went out because it was three of its periods late ends the reason only if the load was low enough by
  then, and otherwise has it itself. A schedule that was read since then, for example an activity poll, doesn't have the
  reason. After a restart during such a rest the reason is back with the next attempt.
- `cancellation-unconfirmed`: an earlier read of its admission group may still run, so the whole group is held.
- `source-changed`: its connection leads to another database than before, so this database is held.

Only a full outbox gives a schedule no reason, because every read waits for room then.
`culprit_collector_readiness_reason{reason="outbox-full"}` shows it. Otherwise `culprit_collector_schedule_overdue`
without any reason means that a read was missed: nothing tried it, and nothing held it back on purpose. When a pool's
rest or a hold ends, the reason goes away at once, and each schedule stays overdue until its own next read. Let an alert
wait for that.

`culprit_collector_stopped_operations_total{connection,reason}` counts reads and other work that ended early, with
their follow-ups, by the same reasons. A rising `admission-expired` means that the collector itself was too late:
nothing was sent, and the database has no part in it. The `locator` in the event of the read, and in
`culprit_collector_failure_diagnostics_total`, names the step that used up the time. In
`capture.admission.deadline` and `source.admission.deadline` an earlier read of the same connection was still ending. In
`capture.open.deadline` and `source.open.deadline` the credentials weren't there, for example a token. A write to the
collector's own disk isn't among them, because the five seconds begin again after each one.

`culprit_collector_work_milliseconds_total{connection,part}` adds up where the time of all scheduled work went. The JSON
event of each piece of work has the same numbers in `times`:

- `rested`: from when it was due until its pool had rested after an earlier read. It's left out if the pool didn't have
  to rest any more. The event says in `reason` what made the rest this long: `pause` for the fixed pause, or `duration`,
  `statements`, `bytes`, `cpu` or `logical-reads` for what that read used most of. `postponed_ms` is the part of the rest
  that comes only after this piece of work. It's above 0 only for the first question about a new lock wait.
- `waited`: from when it could have started until its turn.
- `analysis`: what the collector did before that turn, since the last read: the analysis of earlier captures and the
  search for follow-up questions.
- `prepared`: until its admission was saved. The evidence of a follow-up is read here.
- `started`: until its first statement. This has the last writes to the collector's own disk, and signing in.
- `source`: until the source was closed.
- `stored`: until its rows and its schedule were safe on the collector's own disk.

`prepared` and `stored` use only that disk, and the archive for the evidence of a follow-up. When they grow, the
collector's storage is slow and not the database.

`culprit_collector_schedule_lost_history_seconds_total` adds up the history that expired before a schedule read it.
Unknown completion age is absent. Each line of a schedule has the names from the configuration as its labels:
`connection`, `target` and `schedule`. A password inside a name is hidden, and no metric contains SQL. An operation
completing a historical backfill is not proof that current database telemetry is fresh: use the archived native
coverage and measurement times for that. `culprit_collector_schedule_untracked_sessions{…,missing}` is 1 for a
database whose activity polls open no session incidents. `missing="epoch"` means that the server's start time couldn't
be read, and `missing="member"` means that the server that answered couldn't be identified. Without them the collector
can't tell whether a session in the next poll is still the same one. The polls keep their rows, and the CLI says the
same after each poll. Each database is checked by itself, so the others keep their session incidents.

In elastic pools and in Basic, S0 and S1 databases, Azure SQL Database shows the start time only to the server's
administrators and to members of `##MS_ServerStateReader##`. The collector follows the sessions there without it, because SQL Server never gives two
sessions the same number and login time. The metric stays absent, and the CLI names the role after each poll. If a
restart could have gone unseen, the incident says between which two reads. Outside Hyperscale, all copies of a database
that only answer reads have the same name. Without the start nobody knows which one answered. So no incident opens there,
and the metric is 1.

`culprit_collector_schedule_resting_definitions` counts the query texts and plans that SQL Server didn't deliver in time
although each was asked for alone, and that the collector doesn't ask for right now. Each of them comes back after its
rest. Until then the hours that need it stay incomplete, and their queries say that the text or plan didn't arrive in
time. Only query histories have this line.

`culprit_collector_followup_delay_milliseconds` is the time from the poll that first saw a wait to the start
of the first read about it. It shows the latest such follow-up of each target and recipe, and the `schedule` label is
the recipe's ID. The JSON event of that follow-up has the same number as `followup_delay_ms`. The poll's time
comes from the database's clock and the start of the read from the collector's, so a difference between the two shows up
in it.

`culprit_collector_followup_refused_total` has the same labels and counts only the follow-ups that got no answer because
a right is missing, a setting is off or the server doesn't support the question.
`culprit_collector_stopped_operations_total` counts each of them too, as `source-unavailable` among everything else of
that connection that ended early, so don't add the two up.

When the collector has a rule or failure class, the CLI reports it with the event. A storage class also carries the
numeric OS or SQLite result code when available. An immediate local CLI error can show the system's original
message and any known path. Running service events carry the safe diagnostic.
When a read of a database stops, its diagnostic also has `stopped_read`: the part it had reached, the stream with the
number of its page, for history the `interval` that it asked for, the template ID of the statement that failed with its
times, never its SQL, which limit was reached (one statement or the whole read), and whether the server confirmed the
end. SQL Server reads also give the time of each part. ClickHouse reads don't name their statement. The manifest of
the capture has the same.
If any SQL Server read ends because an answer can't be used, `stopped_read.refused` says why: the name of the column,
what the reader expected there and what came instead (no such column, `NULL`, another type, a number out of range or a
value that can't stand there), or how many rows came. It never has the value. A replication source that can't be used
says the same in its own coverage, and the other sources of that read stay.
The event of a complete capture lists the sources it couldn't read in `unavailable_sources`, each with its reason. A
source that has only a part because the login lacks a right is there too, and the CLI names that right. A list
of tables, indexes or anything else that a schema has is in `cut_lists` if a limit ended it before its last row. For
replication, the three results differ: if the replica changed during the read, the capture is incomplete with
`source-changed`, and nothing is published. If the server had no row for its own replica, the source is unavailable
with `not-found`. If a row was malformed, the source also has `refused`.
The process counter `culprit_collector_failure_diagnostics_total` groups these failures by `operation`, `locator` and
`class`. Storage codes add a `system_code` label such as `os.28` or `sqlite.13`, so different codes for the same
operation, locator and class can have separate series. Missing locator and class values are empty, and an unavailable
code omits `system_code`. Each collector retains up to 2,048 labeled series. Attempts for new labels past that limit
increment `culprit_collector_failure_diagnostics_overflow_total`. Recognized series keep counting.
An incomplete fleet capture carries its stop diagnostic in the live event. The sealed manifest retains its existing
format and records the business status and per-stream results.

The delivery and archive SQLite journals store `quarantine_rule` in the range state together with its phase and problem.
The Outbox stores the rule in `captures.quarantine_rule` in the same transaction as the quarantine. Both save the stable
rule name or null. A module-and-line locator cannot be saved, and a value that fails the rule-name grammar reads as
absent. Each journal requires the SQLite format marker of this version, and the Outbox also its application ID. Owners check the format with a read-only connection before opening the journal for writing.
A format refusal preserves the main database and any existing WAL byte-for-byte, including committed frames left
by a crash. Reading those frames can create or update SQLite's `-shm` file, which indexes the WAL and holds reader
coordination state. A clean Outbox inspection uses a sidecar-free read while it can hold a shared owner lock.
An inspection alongside an active owner uses SQLite's coordinated WAL reader. During the owner's WAL setup
SQLite can create empty sidecars to establish the read snapshot.

Delivery also quarantines a range whose saved manifest or state it can no longer read. The other ranges go on, and the
archive still has the capture.

When the archive can't read the row of a capture in its journal, it reports the rule, deletes the row and registers the
capture again from the Outbox. A commit that the store already has is recognized, so nothing is committed twice. If the
new row can't be read either, or if a file of the capture is damaged or missing, the capture is quarantined in the
Outbox. The archive then goes on with the next one. Other errors while reading a file are tried again.

The files are read once more before they are deleted here. When they no longer match what the archive has, the capture is
quarantined and nothing is deleted or overwritten on either side. The event reports the detail `only-archive-intact`,
because the archive still has the complete copy that was committed. The rule `outbox.archive.manifest_matches` means that
the files are intact, but that this version of the collector prepares another range from them. So start such a version
with an empty queue. Otherwise it quarantines the captures that were archived but are still here, mainly the newest
activity sample of each database. Each of them keeps its slot until you discard it.

A quarantined capture keeps its slot, because the archive never takes it. To give one up, stop the collector and run
`culprit collect outbox discard DIRECTORY OBSERVATION`. The command shows the rule and since when the capture is
quarantined, and deletes nothing. Add `--quarantined` to delete its files and the analysis it still owed. If it was the
record of a failed read, what that read had fetched goes too. A capture that a running investigation or a current
diagnosis needs is refused. The next start of the collector logs what was discarded as `outbox-discarded`, with the ID,
the rule and the time. The `outbox-full` event, `/ready` while the outbox is full and `culprit collect outbox status`
count the quarantined captures.

`culprit collect outbox status` also says in which stages work on the captures of this outbox failed lately, with the
sentences of `/ready`, and it works beside a running collector. The stages `archive`, `eviction` and `delivery` have
their own journal, so only `/ready` and `/metrics` show those. It also names the databases that the collector hadn't read
for a while when it looked last, or only in part, in the words of `database-unread`. A collector that was just started
names those of which it has read nothing after 15 minutes at the earliest.

After reopening, `culprit collect outbox status` shows the rule beside each quarantined capture on its page and counts
across the whole Outbox. `culprit collect outbox recover` shows the counts and rules of captures it quarantined during
recovery. Service startup reports the current Outbox, archive and delivery quarantines, including each capture
quarantined during startup recovery in the Outbox report once. Startup shows up to 128 individual records per journal
and gives the number omitted. Totals by rule cover every quarantined record, including omitted records. Individual
details beyond the startup limit for archive and delivery are outside the current CLI status surface.

Ranges that delivery has quarantined stay on the archive's list of unfinished ranges, each in a row of its own. To send
them again, remove the cause that their rule names, stop the collector and run
`culprit collect service send-again --config collector.json`. The next start finds them in the archive and delivers them
like new ones. On Kubernetes, set the replicas to 0 and run the command in a one-off pod with the image, the
configuration, the volume and the user of the collector. The archive's own quarantines are captures in the Outbox, and
the command doesn't touch them.

A range can have the last news about an incident. Then the incident's next step goes to the warehouse even if it says
nothing new. An incident that is over has no next step, so its readers get the last answer only with this command.

`culprit_collector_quarantined_current` is a gauge grouped by `owner` (`archive`, `delivery`, or `outbox`) and `rule`.
Each owner tracks up to 128 distinct rule names, groups absent or invalid names under `unknown`, and counts entries
with additional names under `overflow`. These counts reflect the saved journal after restart. Previously recorded
quarantines do not increment the new process's live failure counter. An Outbox finalization error that ends the
service is reported by the CLI at exit.
Incoming fleet events validate locators before rendering them. An invalid locator reads as `unknown`.
HTTP retry delays in CLI diagnostics are capped at one day. Notification retry policy owns its wait independently.

Source read metrics retain bounded template references, decoded rows/values, client elapsed time, failures and
cancellation outcomes. Client time is **not database CPU, logical reads or network bytes**. Native cost must be
measured independently in an owned representative workload before production collection is cleared.

The owned SQL Server task-space experiment exercises 1, 16 and 64 allocating sessions, idle/load comparisons,
caller row limits and cancellation. It records per-template native CPU/read/write deltas and sampled grants,
alongside preparation, observer and cleanup costs. Run it only through the disposable fixture:

```sh
export CULPRIT_NATIVE_COST_RECEIPT_DIR="$(mktemp -d)"
python3 dev/smoke-providers.py mssql --test culprit-mssql-provider \
  activity::tempdb::native_tests::qualification::owned_task_space_cost_matrix_preserves_native_work_and_settlement
```

The receipt directory must be absolute and already exist. Missing grant samples do not prove zero grants or a peak;
failed or changed-owner measurements remain invalid. Warm samples, uncontrolled caches and emulated hardware do
not establish a production envelope. This experiment does not issue a qualification receipt or enable a recipe.

The source-authority experiment checks the unchanged context query before, during and after 32 unrelated idle
sessions, using both authority and page-lookup projections. It records actual-plan grant/serial checks and deadline,
shutdown and cleanup outcomes. Use a fresh receipt directory with the same runner:

```sh
export CULPRIT_NATIVE_COST_RECEIPT_DIR="$(mktemp -d)"
python3 dev/smoke-providers.py mssql --test culprit-mssql-provider local_source::native_tests::
```

A fast completed query does not exercise active cancellation. That case stays explicitly unqualified unless the
observer sees the exact source template active. Endpoint evidence does not qualify Azure SQL or Hyperscale.

Default provider smoke tests execute the real selected-writer payload SQL with empty original selectors and verify
bounded completion without unsolicited rows. The stricter writer scenario requires a mapped coordinator wait to
remain observable while all five writer/reader controls are checked. Select it explicitly:

```sh
python3 -B dev/smoke-providers.py mssql-fresh-server --test culprit-provider-roster \
  native_captures::writers::local_native_writer_plans_keep_targeted_writes_separate_from_readers_and_other_resources
```

An expired or unqualified wait fails that positive qualification; it does not by itself establish a collector regression.
Retain failed and successful runs separately. A pass establishes neither a direct latch holder, a per-query causal
share nor representative production cost.

Local recipe qualification uses the selected provider's trusted native issuer and the existing capture owner:

```sh
culprit collect qualification run CONNECTION --recipe RECIPE --selection request.json --outbox DIRECTORY
culprit collect qualification inspect CONNECTION --outbox DIRECTORY
culprit collect qualification revoke CONNECTION --recipe RECIPE --outbox DIRECTORY
```

The selection file requests a measurement; it cannot grant approval. An accepted native result is pinned and
installed for that saved connection, route, recipe and native scope. Restart verifies the original artifact again;
revocation or a changed route withdraws its authority. Only explicitly registered executable provider policy can
issue approval. The built-in SQL Server experiment measures the original eight-query Azure SQL compilation route
but currently refuses approval: its native measurement window is partial, peak-grant evidence is unavailable and
active cancellation remains unproved. Its recorded work is evidence, not permission for automatic collection.

Optional replication fixtures exercise the same native readers used by scans and retained collection:

```sh
python3 -B dev/smoke-providers.py postgres-replication postgres-16-replication
python3 -B dev/smoke-providers.py mysql-replication mysql-no-performance-schema \
  mariadb-replication mariadb-no-performance-schema mysql-moving-replication
export CULPRIT_NATIVE_COST_RECEIPT_DIR="$(mktemp -d)"
python3 -B dev/smoke-providers.py mssql-replication
```

PostgreSQL uses physical streaming, a native slot and a restricted monitor, including revoked replay-function
permissions. MySQL and MariaDB exercise native channel status with Performance Schema on and off; the separate
MySQL moving pair verifies actual source-to-replica position movement. SQL Server uses a populated availability
group and records native work, complete/partial member visibility, query/row limits and confirmed reader shutdown.
Its physical hostnames meet Linux's fifteen-character limit; native admission checks both full owner nonces in
the database name as well as each member's exact hostname.
Each topology owns its generated credentials, loopback ports, labelled containers and network, and removes them on
exit. These tests never select saved connection profiles or cloud resources.

These small disposable topologies prove native semantics and lifecycle behavior, not representative production
cost. A cancellation attempt is verified only when the exact active template was observed and its cancellation
confirmed; a quiet connection after a fast query does not establish that. Unverified cancellation remains explicit,
and these experiments do not enable automatic production recipes.

## Container image, Helm chart and offline packaging checks

Multi-arch collector images (`linux/amd64` and `linux/arm64`) are published to
`ghcr.io/culpritsql/culprit-collector` for each release tag (`:vX.Y.Z`, `:X.Y`, `:latest` and `:sha-<commit>`). A
merge into `main` only builds and tests them. To publish a commit without a release, start the workflow "Collector OCI &
Helm Publish" by hand. The image then gets `:sha-<commit>` and `:main`. It runs `/usr/local/bin/culprit` directly, so
operators can generate warehouse schema DDL without installing a local CLI:

```sh
docker run --rm ghcr.io/culpritsql/culprit-collector:v0.7.4 collect schema --store adx --format json
```

The companion OCI Helm chart (`oci://ghcr.io/culpritsql/charts/culprit-collector`, source in
`deploy/helm/culprit-collector`) parameterizes `deploy/collector/kubernetes.yaml`, `config.example.json` and
`connections.example.toml` for one static shard (`StatefulSet`). It defaults to `replicaCount: 0`, enforces at most
one replica with `ReadWriteOncePod` and `OnDelete` updates, rejects inline secrets in `connections`, and requires
explicit `activation.sourceQuiescent=true` or `activation.deliveryOnly=true` before `replicaCount=1` renders.

### Move a collector to 0.7.4

Version 0.7.4 can't open the state directory or the recovery prefix of an earlier version. A start with an old state
directory ends with an error that names the file, its format and this page, and it changes nothing. Under Kubernetes,
`kubectl describe pod` shows that error as the message of the last state. Go through these steps in this order:

1. **Drain delivery with the old version.** Start it with `--delivery-only`, which is `activation.deliveryOnly=true` in
   the chart. It then reads no database and sends what it still has. It is done when `/metrics` shows 0 for both
   `culprit_collector_outbox_pending_captures` and `culprit_collector_undelivered_ranges`. Quarantined captures and
   ranges are never sent by themselves. `culprit collect outbox status` lists the captures with their reason.
2. **Stop it,** and verify that none of its reads still runs on a database server.
3. **Update the warehouse** as described below. Six tables have changed. Do it only when every collector that writes to
   this warehouse has drained its delivery, because the old version can't deliver any more after it.
4. **Choose an unused `persistence.generation` and an unused recovery prefix.** Keep the old ones for now: they may be
   the only copy of what wasn't delivered. [Review retired storage](archive-retirement.md) before reclaiming space.
5. **Check `limits` in the configuration** if you changed them. The collector refuses to start with limits for its queue
   that one damaged capture would use up, and names the least that is enough. With the default read budget that is 7
   captures and 255 MiB, and with the shipped configuration 383 MiB for MySQL and MariaDB. The defaults, 8,192 captures
   and 1 GiB, are far above it.
6. **Start 0.7.4** in the two steps of the [chart setup instructions](../deploy/helm/culprit-collector/README.md). Keep
   both values unchanged on later restarts.
7. **Check that it runs.** `/ready` answers 200, `culprit_collector_starts_within_an_hour` stays where it is, and the
   first captures are in the warehouse within a few minutes.

**What is lost if you don't drain:** the new version reads neither the old state directory nor the old prefix. So
captures that only the old directory has never reach the archive, and those that only the old archive has never reach the
warehouse. The old version can still deliver them as long as both exist and the warehouse isn't updated yet. After the
update it can't: in ClickHouse it finds a column of another type and sends nothing. In ADX its incidents and findings
arrive without the columns that 0.7.4 no longer writes, so they never match the archive and are quarantined.

With or without draining, the new version doesn't know which incidents were open. One that still goes on starts as a new
incident.

#### Update the warehouse for 0.7.4

`CulpritIncidentsV1` and `CulpritFindingsV1` have new columns: who took part, who is responsible, how sure that is and
what it cost. `CulpritQueryRuntimeV1` has a new one that says whether somebody forced the plan. In `CulpritQueryWaitsV1`
the total can now be missing, and ClickHouse needs another column type for that. `CulpritPublishedRangesV1`, the table of
the publications, has the name of the database in columns, how many rows were delivered, which read an analysis judged,
and when it arrived. `CulpritChangesV1` also says which read was judged. The status and the alerts read these columns
instead of a description of each publication, so they stay fast when the archive grows. The collector never changes the
warehouse. Until everything is there it sends nothing, and `/ready` names what is missing as `columns-missing`. Delivery
goes on by itself once it is there.

The printed functions and views change as well. They return only rows that were written with the tables of the version
that printed them. Until you replace them, they show nothing of 0.7.4. Afterwards they show nothing older, so read older
rows from the tables themselves. There the new columns are empty.

Alerts go by when something arrived in the warehouse. What was there before the upgrade counts as having arrived long
ago, so it raises no alarm.

In ADX, turn the printed commands into an upgrade, and run the result as a database admin. It adds the columns, replaces
the ingestion mappings and the functions, and lets ADX keep the time of arrival of each publication:

```sh
docker run --rm ghcr.io/culpritsql/culprit-collector:v0.7.4 collect schema --store adx --format json |
  jq -r '".execute database script with (ContinueOnErrors=false) <|\n" + ([.commands[]
    | sub("^\\.create table (?<name>\\w+) \\("; ".create-merge table \(.name) (")
    | sub("^\\.create "; ".create-or-alter ")] | join("\n\n"))' > adx-upgrade.kql
```

In ClickHouse, change the tables and replace the views:

```sh
cat > clickhouse-upgrade.sql <<'SQL'
ALTER TABLE CulpritIncidentsV1
    ADD COLUMN IF NOT EXISTS CaseId String,
    ADD COLUMN IF NOT EXISTS Headline Nullable(String),
    ADD COLUMN IF NOT EXISTS Score Float64,
    ADD COLUMN IF NOT EXISTS Confidence String,
    ADD COLUMN IF NOT EXISTS ConfidenceReasons String,
    ADD COLUMN IF NOT EXISTS Sql Nullable(String),
    ADD COLUMN IF NOT EXISTS SqlKind Nullable(String),
    ADD COLUMN IF NOT EXISTS QueryIds String,
    ADD COLUMN IF NOT EXISTS PlanIds String,
    ADD COLUMN IF NOT EXISTS Shares String,
    ADD COLUMN IF NOT EXISTS SharesOverDay String,
    ADD COLUMN IF NOT EXISTS Waiting Nullable(String),
    ADD COLUMN IF NOT EXISTS Claims String,
    ADD COLUMN IF NOT EXISTS Participants String,
    ADD COLUMN IF NOT EXISTS WaitEdges String,
    ADD COLUMN IF NOT EXISTS SharedWaits String,
    ADD COLUMN IF NOT EXISTS ResponsibleParts String,
    ADD COLUMN IF NOT EXISTS Caveats String,
    ADD COLUMN IF NOT EXISTS JudgedReadUntil DateTime64(9, 'UTC');
ALTER TABLE CulpritFindingsV1
    ADD COLUMN IF NOT EXISTS CaseId String,
    ADD COLUMN IF NOT EXISTS SubjectId String,
    ADD COLUMN IF NOT EXISTS Headline Nullable(String),
    ADD COLUMN IF NOT EXISTS Score Float64,
    ADD COLUMN IF NOT EXISTS AttributionStatus String,
    ADD COLUMN IF NOT EXISTS ConfidenceReasons String,
    ADD COLUMN IF NOT EXISTS Outlook Nullable(String),
    ADD COLUMN IF NOT EXISTS Sql Nullable(String),
    ADD COLUMN IF NOT EXISTS SqlKind Nullable(String),
    ADD COLUMN IF NOT EXISTS QueryIds String,
    ADD COLUMN IF NOT EXISTS PlanIds String,
    ADD COLUMN IF NOT EXISTS Shares String,
    ADD COLUMN IF NOT EXISTS SharesOverDay String,
    ADD COLUMN IF NOT EXISTS Waiting Nullable(String),
    ADD COLUMN IF NOT EXISTS Claims String,
    ADD COLUMN IF NOT EXISTS Participants String,
    ADD COLUMN IF NOT EXISTS WaitEdges String,
    ADD COLUMN IF NOT EXISTS SharedWaits String,
    ADD COLUMN IF NOT EXISTS ResponsibleParts String,
    ADD COLUMN IF NOT EXISTS JudgedReadUntil DateTime64(9, 'UTC');
ALTER TABLE CulpritChangesV1
    ADD COLUMN IF NOT EXISTS JudgedReadUntil DateTime64(9, 'UTC');
ALTER TABLE CulpritQueryRuntimeV1
    ADD COLUMN IF NOT EXISTS IsForced Nullable(Bool);
ALTER TABLE CulpritQueryWaitsV1
    MODIFY COLUMN TotalWait Nullable(String);
ALTER TABLE CulpritPublishedRangesV1
    DROP PROJECTION IF EXISTS ByResourceTime;
ALTER TABLE CulpritPublishedRangesV1
    ADD COLUMN IF NOT EXISTS DeliveredRows Int64,
    ADD COLUMN IF NOT EXISTS ConnectionAlias Nullable(String),
    ADD COLUMN IF NOT EXISTS DatabaseName Nullable(String),
    ADD COLUMN IF NOT EXISTS Environment Nullable(String),
    ADD COLUMN IF NOT EXISTS JudgedSourceId Nullable(String),
    ADD COLUMN IF NOT EXISTS JudgedReadUntil Nullable(DateTime64(9, 'UTC')),
    ADD COLUMN IF NOT EXISTS OutputCoverage Nullable(String),
    ADD COLUMN IF NOT EXISTS AnalysisId Nullable(String),
    ADD COLUMN IF NOT EXISTS RecordedAt Nullable(DateTime64(9, 'UTC')),
    ADD COLUMN IF NOT EXISTS Analyzer Nullable(String),
    ADD COLUMN IF NOT EXISTS RulesVersion Nullable(String),
    ADD COLUMN IF NOT EXISTS ConclusiveChecks Nullable(String),
    ADD COLUMN IF NOT EXISTS ArrivedAt DateTime64(9, 'UTC') DEFAULT now64(9, 'UTC');
ALTER TABLE CulpritPublishedRangesV1
    UPDATE ArrivedAt=toDateTime64(0, 9, 'UTC') WHERE DeliveredRows=0 AND isNull(JudgedReadUntil)
    SETTINGS mutations_sync=2;
ALTER TABLE CulpritPublishedRangesV1
    ADD PROJECTION IF NOT EXISTS ByResourceTime
    (SELECT * ORDER BY (ContractId, RecoveryStoreId, ResourceId, CollectedUntil, RangeId));
ALTER TABLE CulpritPublishedRangesV1
    MATERIALIZE PROJECTION ByResourceTime SETTINGS mutations_sync=2;
SQL
docker run --rm ghcr.io/culpritsql/culprit-collector:v0.7.4 collect schema --store clickhouse --format json |
  jq -r '.commands[] | sub("^CREATE VIEW IF NOT EXISTS"; "CREATE OR REPLACE VIEW") + ";\n"' >> clickhouse-upgrade.sql
```

Both scripts can run again if one stopped halfway. The one for ClickHouse writes the publications anew, because their
second sort order has to contain the new columns. The two statements with `mutations_sync=2` therefore wait until that is
done. The table holds one row for each publication and none of the measured data.

From a version before 0.7.2, ClickHouse also needs the two columns of the next section. In ADX the commands above add them.

To see that every table has changed, ask for one column of each. In ADX, this returns five rows:

```kusto
union (CulpritIncidentsV1 | getschema | extend Table="CulpritIncidentsV1"),
      (CulpritFindingsV1 | getschema | extend Table="CulpritFindingsV1"),
      (CulpritChangesV1 | getschema | extend Table="CulpritChangesV1"),
      (CulpritPublishedRangesV1 | getschema | extend Table="CulpritPublishedRangesV1"),
      (CulpritQueryRuntimeV1 | getschema | extend Table="CulpritQueryRuntimeV1")
| where ColumnName in ("JudgedReadUntil", "IsForced")
| project Table, ColumnName, ColumnType
```

ADX also has to keep the time of arrival. `Policy` of this answer says that `IsEnabled` is true:

```kusto
.show table CulpritPublishedRangesV1 policy ingestiontime
```

In ClickHouse, this returns seven rows, and the type of `TotalWait` is `Nullable(String)`:

```sql
SELECT table, name, type FROM system.columns
WHERE database=currentDatabase() AND (table, name) IN (('CulpritIncidentsV1','JudgedReadUntil'),
    ('CulpritFindingsV1','JudgedReadUntil'), ('CulpritChangesV1','JudgedReadUntil'),
    ('CulpritPublishedRangesV1','JudgedReadUntil'), ('CulpritPublishedRangesV1','ArrivedAt'),
    ('CulpritQueryRuntimeV1','IsForced'), ('CulpritQueryWaitsV1','TotalWait'));
```

Then generate the [query helpers](warehouse-queries.md) again and install them: `PilotAnswers` is new, and the others
return the new columns. The helpers for alerts, such as `PilotNewIncidents`, now go by
[what arrived](warehouse-queries.md#alerts-over-recorded-answers) and return the ten worst with the number of all.
`SeenFrom`, `SeenUntil` and `IsOpen` say since when an incident goes on or that it is over. If you use the Grafana
alerts, import them again: the old ones don't see what an outage held back.

To see that the new query helpers are installed, ask for the new column of an alert. The label can be any text. In ADX,
this returns one row:

```kusto
PilotNewIncidents("any", ago(5m), now(), now()) | getschema | where ColumnName == "ArrivedAt"
```

In ClickHouse, this returns a number. An older helper answers with an error that names `ArrivedAt`:

```sql
SELECT count(ArrivedAt) FROM PilotNewIncidents(resource='any', from=now64(9)-INTERVAL 5 MINUTE,
                                             until=now64(9), asof=now64(9));
```

Some columns are no longer written: `AffectedQueries`, `CulpritQueries`, `CandidateQueries`, `Mechanism` and `Caller` in
`CulpritIncidentsV1`, and `OriginalQuery` and `EstablishedCause` in `CulpritFindingsV1`. They may stay. The collector
ignores columns that it doesn't know. Dropping them also deletes what older versions wrote there. If nobody needs that
any more, drop them after the update. In ADX:

```kusto
.drop table CulpritIncidentsV1 columns (AffectedQueries, CulpritQueries, CandidateQueries, HasMechanism, Mechanism, Caller)
.drop table CulpritFindingsV1 columns (OriginalQuery, EstablishedCause)
```

In ClickHouse:

```sql
ALTER TABLE CulpritIncidentsV1 DROP COLUMN IF EXISTS AffectedQueries, DROP COLUMN IF EXISTS CulpritQueries,
    DROP COLUMN IF EXISTS CandidateQueries, DROP COLUMN IF EXISTS Mechanism, DROP COLUMN IF EXISTS Caller;
ALTER TABLE CulpritFindingsV1 DROP COLUMN IF EXISTS OriginalQuery, DROP COLUMN IF EXISTS EstablishedCause;
```

### Move a collector to 0.7.2

Version 0.7.2 can't open the outbox, the journals or the recovery prefix of 0.7.1. Drain delivery, stop the old
collector and verify that its source work has stopped. Then follow the
[chart setup instructions](../deploy/helm/culprit-collector/README.md) with an unused `persistence.generation` and a
fresh recovery prefix. Keep both values unchanged on later restarts.

**Update the warehouse before the first start.** Two tables have a new column: `Purpose` in
`CulpritCollectorConnectionsV1` and `DatabaseIdentified` in `CulpritPublishedRangesV1`. The collector never changes the
warehouse. Without them it sends nothing, and `/ready` names them as `columns-missing`. Delivery goes on by itself once
they are there.

`collect schema --store adx` prints commands for an empty database. For an existing one, turn them into commands that add
what is missing, and run the result as a database admin:

```sh
docker run --rm ghcr.io/culpritsql/culprit-collector:v0.7.4 collect schema --store adx --format json |
  jq -r '".execute database script with (ContinueOnErrors=false) <|\n" + ([.commands[]
    | sub("^\\.create table (?<name>\\w+) \\("; ".create-merge table \(.name) (")
    | sub("^\\.create "; ".create-or-alter ")] | join("\n\n"))' > adx-upgrade.kql
```

Existing rows stay, and the new columns are empty in them. The ingestion mappings belong to the change, and the collector
can't see whether they are up to date: a row that ADX accepts without its new column never matches the archive, so its
range is quarantined. The generated functions
return only rows that were written with the current tables. Read older rows from the tables themselves.

ClickHouse needs both columns too. The printed `CREATE TABLE IF NOT EXISTS` leaves an existing table as it is, so add them
yourself, and replace the views:

```sh
echo 'ALTER TABLE CulpritCollectorConnectionsV1 ADD COLUMN IF NOT EXISTS Purpose String;
ALTER TABLE CulpritPublishedRangesV1 ADD COLUMN IF NOT EXISTS DatabaseIdentified Nullable(Bool);' > clickhouse-upgrade.sql
docker run --rm ghcr.io/culpritsql/culprit-collector:v0.7.4 collect schema --store clickhouse --format json |
  jq -r '.commands[] | sub("^CREATE VIEW IF NOT EXISTS"; "CREATE OR REPLACE VIEW") + ";\n"' >> clickhouse-upgrade.sql
```

### Check the image and the chart

To run the offline container and Helm contract checks locally on a glibc-compatible Linux builder:

```sh
cargo build --locked --release -p culprit-cli
python3 dev/licenses.py
python3 -B dev/smoke-container.py --binary target/release/culprit
python3 -B dev/smoke-helm.py --binary target/release/culprit
```

CI uses Ubuntu 22.04 (`linux/amd64`) and Debian bookworm (`linux/arm64`). `dev/smoke-container.py` refuses a
macOS/Windows executable before Docker, stages only the executable, licenses and `Dockerfile` into a private build
context, and tests the image with networking disabled, a non-root user, read-only filesystem and dropped capabilities.
`dev/smoke-helm.py` lints the chart, exercises its activation/secret refusal gates, validates rendered Azure/ADX and
S3/ClickHouse configurations through `culprit collect service validate`, and packages the chart archive. Workflows
publish artifacts to GHCR only; they never deploy to a Kubernetes cluster.


### Recorded native cache ratios

`culprit collect evidence analyze --analysis counter-ratios` uses only the original `OperationalSamples` capture and
its source coverage. A scan shows the same explanation inside its report of performance counters, and on its own only if
that report has none. RBPEX inputs come from the
existing performance-counter read: native object, instance, counter types and shared scope must match. Raw integers
and rejected signed native inputs remain exact; missing inputs, an unknown profile, a zero base or a numerator above
its base withhold the percentage. There is no selected-database denominator, recent rate, pressure grade or query-cause
claim. Native read time is independent of counter reset/lifetime, and unavailable archive rows remain partial.

The query retains at most 128 native counter rows and adds no default roundtrip. That cap does not bound native counter
enumeration work. Actual Hyperscale compatibility and measured native cost remain unqualified; boxed SQL Server
fixtures cannot establish positive RBPEX support.

### Performance counters and Hyperscale log components

`--analysis performance-counters` explains the original execution-memory, optimizer/cache-memory,
parameterization, temporary-table, plan-cache and log-flush counters. Their 34 fixed names share the existing
native SELECT; plan-cache instances are finite and database log counters use only `_Total`. Native types determine
units and gauge/cumulative/fraction meaning. Shared counters remain shared; missing fields remain unknown.
Collection time does not supply a reset boundary or justify a recent rate. The SDK, CLI, Health and MCP reuse
the same interpreter and existing cache-ratio policy.

For an explicit Hyperscale read into an existing outbox:

```sh
culprit collect once CONNECTION --collection hyperscale-log-components --outbox DIRECTORY
```

This dedicated source reads `sys.dm_hs_database_log_rate(DB_ID())` for the selected database. It validates the
native schema, permissions and updateability before reading, and rechecks the same authority afterward.
Its ceilings are 1,024 rows, 2 MiB, one second per statement and five seconds overall; the source declares
at most ten queries including admission and rechecks. A standalone read uses eight; its cost evidence cannot
qualify the ten-query incident route. These limits do not establish server CPU/I/O cost approval.
See the [native function and required permission](https://learn.microsoft.com/en-us/sql/relational-databases/system-functions/sys-dm-hs-database-log-rate).

`--analysis hyperscale-log-components` replays committed evidence through the same pure view. Maximum log rates,
catch-up rates and unapplied-log bytes retain their separate units, zeroes and unknowns. Component GUIDs and
native role codes remain independent. A report clock without an offset is not relabeled UTC or matched to a wait
clock. These reports alone establish neither query ownership, measured throughput nor a catch-up estimate.
