# Operator dashboard and alerts

The existing `collect queries` command generates a namespace-bound script and import documents for an existing
Grafana installation. The ADX and ClickHouse packs read the same eligible published incident, finding and change
contracts as the normal warehouse workflow. No source database, new warehouse table, detector, deployment, contact
point or remediation is added. [Warehouse queries](warehouse-queries.md) describes the exact publication and
original-revision guards.

## Generate for one existing namespace

Use an existing evidence configuration, the actual analyzer build identity and the installed collector rules policy:

```sh
culprit collect queries --config archive.json --name Pilot \
  --history-from 2026-11-01T00:00:00Z --rules-version "$CULPRIT_RULES_VERSION" \
  --analyzer-version "$CULPRIT_ANALYZER_VERSION" \
  --analyzer-revision "$CULPRIT_ANALYZER_REVISION" --format json > operator-pack.json
jq -r '.script' operator-pack.json > query-helpers.txt
jq '.operator.dashboard' operator-pack.json > culprit-dashboard.json
jq '.operator.alerts' operator-pack.json > culprit-alerts.paused.json
```

Omit `--analyzer-revision` only when the recorded analyzer genuinely has no revision. Generation validates the
selected recovery namespace through the existing bounded EvidenceService session. Contract/schema/store IDs are
bound once in the helper script; operators enter an approved name and time window, not receipt hashes. Keep the
configuration and generated bindings in the deployment's existing access boundary. Hidden bindings do not replace
warehouse authorization.

Review and apply `query-helpers.txt` explicitly to the same existing warehouse database, after the normal schema
assets. This creates or replaces helper functions/views only. It dynamically discovers eligible publications;
new resources do not require regenerating a roster. Resource-scoped eligibility and interpretation policies remain
the same. Server-side eligibility is not raw original/EOF authentication: open an incident or artifact in Culprit
for that existing proof path.

## Import the dashboard

Import `culprit-dashboard.json` through Grafana's dashboard import and select the existing data source for that
exact warehouse database. Configure its default database (and ADX cluster) beforehand. Neither the pack nor
Culprit supplies Grafana credentials. Use the installed plugin's read-only identity and existing row/access policy.
For ClickHouse, that identity needs `readonly = 2`. With `readonly = 1` the server refuses every query of the pack,
because each one sets its own limits for time and rows.
Background alerts need a separately approved datasource authentication mode that works without an interactive user;
do not silently substitute a broader service identity.

The pack uses the classic dashboard JSON model and eight table panels: published resource labels, source
acquisitions, diagnosis availability, incident heads, original revision history, high-severity actionable findings,
changes and native deadlock events. Every panel is a bounded sample of at most 501 retained rows. Table filters
operate on that sample, not a complete fleet or time-window query. Use the ordinary parameterized resource/window
helpers or Culprit's paged warehouse workflow for a selected resource. No untrusted resource text is interpolated
into the dashboard's SQL. Native resource/source/member generations remain separate.

Incident tables keep victim summary, attribution status, participants with their clients and statements, the waits
between them, what was seen and what is only possible, developer action and verification. Missing fields stay unavailable. Native deadlock
counts are graph metadata, not query attribution or a Culprit cause/action; use the original graph and incident
analysis for those. Findings use the recorded `high` severity, actionable state and inactive flag; they are not
promoted to a new outage. Changes retain native time labels and comparison bounds; proximity is not causality.
Resolved originals remain in incident history. Resource, acquisition and availability panels use the current warehouse
selection clock; the time picker bounds the incident/history/finding/change/native-event panels. A window before the
configured retained-publication floor is unavailable, not a healthy empty period.

Set a warehouse/data-source timeout appropriate to the deployment (the ClickHouse models also request a 30-second
server limit). Query results are bounded to 8 MiB. Table responses are capped at 501 rows; alert results at 10,000
instances. Limit errors are errors, not a silent subset of alert instances. These limits do not establish a measured
warehouse cost or ingestion latency. Review the query plans/cost under the deployment's real retention and fleet.

The [ADX plugin](https://grafana.com/docs/plugins/grafana-azure-data-explorer-datasource/latest/) currently requires
Grafana Enterprise or an eligible Grafana Cloud plan. The [ClickHouse plugin](https://grafana.com/docs/plugins/grafana-clickhouse-datasource/latest/)
has its own Grafana/plugin version requirements. Follow those supported combinations. The generated model uses each
plugin's native raw query fields; deployment validation must include an actual import/query against the installed
plugin version. See the [classic JSON model](https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/view-dashboard-json-model/).

## Provision paused alerts

`culprit-alerts.paused.json` is a Grafana file-provisioning document for a self-managed installation. Replace
`REPLACE_WITH_EXISTING_DATASOURCE_UID` with the same existing datasource UID, and choose the existing Grafana
organization/folder as appropriate. Review it before copying it into that installation's `provisioning/alerting`
directory. Every rule starts paused. The file creates no contact points or notification policies. File-provisioned
rules must be maintained through their provisioning owner; Grafana Cloud requires its own supported alert
configuration workflow rather than copying this file into a directory. See [Grafana file provisioning](https://grafana.com/docs/grafana/latest/alerting/set-up/provision-alerting-resources/file-provisioning/).

The two examples are deliberately different:

- **Newly recorded incident:** an incident arrived in the warehouse for the first time within the last five minutes. It
  goes by the arrival and not by the time of the incident, so what an outage of the archive, the warehouse or the
  collector held back raises the alarm when it arrives, even if the incident is over by then. It is raised once: newer
  rules, later records and a second delivery stay silent. If the first analysis of a read couldn't see the incident, the
  one that can see it raises the alarm. The ten worst incidents have an alarm each, with the label `Kind` set to
  `incident`. If more arrive at once, one more alarm with `other-incidents` counts the rest. The other labels contain
  the name of the database (`ConnectionAlias`) and the resource/target/original-scope/source/episode/controller
  identities, so new wording, rules or records don't rename an alarm. If the incident began more than ten minutes before
  it arrived, the labels `SeenFrom` and `ArrivedAt` say both times. The linked dashboard has the cause, the action, and
  since when and until when it went on.

  The alarm ends five minutes after the incident arrived, whether or not the incident is over. If your alerting system
  says “resolved” then, that is no all-clear. The text of the alarm says so too, and you can turn these messages off at the
  contact point (“Disable resolved message” in Grafana). `culprit collect notify` says when an incident is over. If a
  database's incident goes on in the one of its server, its alarm ends too, and the server's incident has an alarm of its
  own.

  Something that was over in a moment, such as a deadlock or a failed job, is an incident too and has no alarm of its own.
  If it is older than 24 hours when it arrives, it raises no alarm. It is in the answers and in the view of the time in
  which it happened. Each deadlock is an incident of its own. If a job fails again within 48 hours, that belongs to the same
  incident, and an incident that was told stays silent. If the job went well in between and its last failure was at least
  12 hours ago, the next failure is a new incident with an alarm of its own. So a nightly job that somebody repaired in the
  morning is told again when it fails the next night. If nobody knows whether it went well in between, it stays the same
  incident, which says so.
- **Evidence availability:** something that Culprit should have is missing. The label `Kind` says what:

  | `Kind` | What is missing |
  |---|---|
  | `collection` | A read of a database is late |
  | `diagnosis` | The analyses of a database stopped, or they don't fit this installation: another version of the rules wrote them, or rows are missing |
  | `diagnosis-unavailable` | A database is read regularly and has never been analyzed |
  | `incident-held-back` | An incident that can't be told, because its first record is missing or its copies contradict each other. `ConnectionAlias`, `Incident` and `EpisodeId` say which. It ends 24 hours after the incident's last record |
  | `acquisition-unavailable` | Only Culprit's own diagnosis output is published, and no read of a database |
  | `namespace-unavailable` | Nothing at all is published |
  | `arrival-time-unavailable` | ADX only: what arrived in the last day has no time of arrival, so no new incident can raise an alarm. The policy `ingestiontime` of `CulpritPublishedRangesV1` is off. `.alter table CulpritPublishedRangesV1 policy ingestiontime true` turns it on |

  The label `ConnectionAlias` names the database. If it was read through several connections in the last 7 days, it has
  all their names, so the alarm keeps its labels.

A read is late after three times the usual distance between two of its reads, and never before the age that you pass
(30 minutes in the examples). Culprit takes the usual distance from the last 7 days. Until it is known, a read is late
after 36 hours, the longest time that a schedule can leave between two reads. So a source that delivered once and then
stopped raises the alarm too, only later. If another server of the same database delivers the same source, nothing is late.

After 7 days without a read, the alarm ends. The table of source acquisitions keeps the row, with `no-longer-read` and the
time of the last read. The alarm doesn't look at analyses that could judge only a part: `partial` in `Status` shows those.
A collector that never published anything can't be listed, and no alarm says that a database is down.

The incident rule treats an empty query as no new incident; the separate availability rule treats missing data as
alerting. All execution errors remain errors. Results are numeric tables with one value and unique stable string
labels, consumed directly by a threshold; see [Grafana tabular alerts](https://grafana.com/docs/grafana/latest/alerting/examples/table-data/).

The two rules are in groups of their own, because Grafana evaluates all rules of a group equally often:

| Rule | Evaluated | Looks back |
|---|---|---|
| Newly recorded incident | every minute | 5 minutes, by arrival |
| Evidence availability | every 5 minutes | at what is missing now, and 24 hours for incidents that can't be told |

An incident can't wait. A read counts as late after 30 minutes at the earliest, so 5 minutes more hardly matter, and this
question costs much more: it reads the state of every source and every database. To ask it every minute as well, set the
`interval` of the group whose name ends in `-coverage` from `5m` to `1m` in `culprit-alerts.paused.json`.

Adjust the times only after observing source cadences and end-to-end publication behavior. The window of the incident
rule means "arrived within these five minutes" and not "happened within them". A window has to be several times as long
as the time between two evaluations, because an evaluation can be late or fail, and a row can become visible some
seconds after its time of arrival. A restored warehouse can give its rows a new time of arrival: pause this rule until
the restore is through. Restart and notification routing also need the alert system's existing deduplication policy; this is not an exactly-once acknowledgement log.

Native `EventAt`, controller `OriginalRecordedAt`, the server's time of what was judged in
`OriginalObservedFrom/Until` (for an incident from its first poll to its last), independent original Query Store
intervals, and `InterpretationRecordedAt` are separate. Source freshness uses published raw acquisition
`CollectedUntil`, excluding local diagnostics/derived outputs. Historical Gold aliases attached to an exact
resource are retained labels, not a current source identity. `ArrivedAt` is the warehouse's own time and only the
alerts have it: `PublicationTimeKnown` is false everywhere else. Configured-fleet/native-history coverage remains
unknown. Zero findings alone never means complete evaluated coverage or recovery.

## Optional ADX queued-ingestion batching

The collector needs no batching policy, and none is in the default helper script. ADX then holds accepted rows back
for up to five minutes, and a published range waits twice: once for its data and once for its publication row. A
shorter window only makes that faster. An ADX operator with the existing
Table Admin permission may review the separate `opt-in-adx-queued-batching` example in the ADX JSON assets. It names
every table that Culprit writes and the publication table, because a range is published only when all of its tables
have arrived. One table that is left out keeps the whole delay. Print it from the generated pack:

```sh
jq -r '.examples[] | select(.name == "opt-in-adx-queued-batching").query' operator-pack.json
```

The window in the example is 30 seconds, and the choice is yours. A shorter window makes ADX write more and smaller
extents, which costs ingestion and merge capacity on every table. Measure that before and after the change, on one
deployment first:

```kusto
.show capacity | where Resource in ("Ingestions", "ExtentsMerge")
.show commands | where StartedOn > ago(1h) and CommandType in ("DataIngestPull", "ExtentsMerge")
| summarize Operations=count(), Cpu=sum(TotalCpu) by CommandType
```

Save the policies that `.show table <name> policy ingestionbatching` returns, so you can put them back. Then set
[`delivery.batching_window_seconds`](collector.md#adx-delivery-modes) to the same window. Without it the collector
still looks for the rows once a minute.

This is an explicit opt-in change to the customer's queued-ingestion policy, not a ClickHouse or source database
setting. `alter-merge` retains unspecified batching settings. It does not change the collector cadence, publication
membership gate or native budgets; the publication row is still usable only after the existing receipt/membership
conditions. It does not establish an actual publication latency or an SLA. See [ADX batching policy](https://learn.microsoft.com/en-us/kusto/management/batching-policy)
and [alter-merge table policy](https://learn.microsoft.com/en-us/kusto/management/alter-merge-table-ingestion-batching-policy).
This document and asset generation perform no warehouse/cloud mutation.

## Measure how fast evidence arrives (ADX)

Four examples in the ADX pack measure the way of a capture into the warehouse and the time between two polls. They
only read, need nothing but the tables, and take a window in UTC:

```sh
jq -r '.examples[] | select(.name == "activity-freshness-standalone").query' operator-pack.json
```

The caller passes `window_from` and `window_until` as query parameters. To run a query by hand, replace its `declare`
line with `let window_from=ago(70m); let window_until=ago(10m);`. Let the window end ten minutes ago, because later
captures may still be on their way.

- `activity-freshness-standalone`: from the end of each activity poll until its rows can be read, by database.
- `incident-freshness-standalone`: the same for the first revision of each incident, from its first observation. No
  incident in the window means that nothing was verified.
- `poll-gaps-standalone`: the time between two complete polls, by database and source, for activity and for retained
  events such as deadlocks. The time before the first and after the last poll of the window counts too.
- `long-poll-gaps-standalone`: each of these gaps above 75 seconds, with what happened in it.

The two gap queries expect a connection of its own for every database. They can't tell a database from a target for its
elastic pool that uses the same connection.

The two freshness queries count what can be read, what is pending, and what is overdue after 120 seconds. They show
the median and the 95th percentile in seconds: `Rows…` for the rows, `Marker…` for the publication row that follows
them, and `Readable…` for the whole way. `InTimePercent` counts an overdue capture as a miss, although it has no time
yet. A retry doesn't count again, because every capture and every incident revision keeps its identity. `MissingTimes`
counts what can be read but has no arrival time. `CapturesNotPublished` counts complete reads of any kind that the
collector reported and the warehouse doesn't show.

The queries only know what has arrived in part. An incident of which the warehouse has no row at all is in no column, and
`InTimePercent` can still be 100. The same goes for a poll, but `CapturesNotPublished` counts it. Look at the collector's
`culprit_collector_undelivered_ranges` too before you trust a good number.

| Stage | In the warehouse | In the collector's JSON events |
| --- | --- | --- |
| Capture finished | `CollectedUntil` | `collection` |
| Recorded locally | `OriginalRecordedAt` for incidents | |
| Archived and queued | | `delivery`, `times.admitted_ms` |
| Sent for the first time | | `delivery`, `times.dispatched_ms` |
| Rows visible | `ingestion_time()` of the rows | `delivery`, `times.acknowledged_ms` when the collector saw them |
| Publication row visible | `ingestion_time()` in `CulpritPublishedRangesV1` | `delivery` with the phase `published` |
| Readable | The publication row and all rows that it names, by the eligibility rules | |

`ingestion_time()` is approximate. ADX can set it before the rows are visible, so the real delay can be a little
longer. It is empty for tables without an `IngestionTime` policy. Capture times come from the database server or the
collector and arrival times from ADX, so a difference between their clocks is part of each delay.

`LikelyReason` in `long-poll-gaps-standalone` is a first guess in this order:

- `source-unavailable`: a poll in the gap ran, and the source had no answer.
- `poll-incomplete`: a poll in the gap stopped at one of its limits.
- `publication-pending`: a complete read isn't published. It may still arrive and close the gap.
- `pressure-stop`: the collector left a read out on purpose, because the server was under pressure.
- `read-failed`: a read ended with an error.
- `missed-poll`: nothing is known about the gap. When a pool is full, all its databases rest, and only the one whose read
  was refused has a `pressure-stop`. Look for one in another database of the same pool. A database without a deadlock
  schedule also shows up here as soon as another database of its engine has one.

A receipt names its connection and not its source. The reasons `publication-pending`, `pressure-stop` and
`read-failed` can therefore come from another read of the same database. The collector's `collection` events name the
schedule and decide.

The receipts travel the same way as the evidence. When a collector delivers nothing at all, the queries show a long
gap at the end and no reason, and after a day they don't list its databases any more. Its metrics then tell more: `culprit_collector_undelivered_ranges` and the [oldest
waiting capture of each stage](collector.md#identity-storage-and-probes).
