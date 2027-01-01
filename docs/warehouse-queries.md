# Published diagnoses in ADX and ClickHouse

Culprit emits the same incident, finding and change contracts to both warehouses. These helper assets select those
recorded answers; they contain no SQL/KQL diagnostic rules and never query an application database.

Generate one binding for the existing evidence configuration and exact interpretation policy:

```sh
culprit collect queries --config archive.json --name Pilot \
  --history-from 2026-11-01T00:00:00Z --rules-version "$CULPRIT_RULES_VERSION" \
  --analyzer-version "$CULPRIT_ANALYZER_VERSION" --format text > query-helpers.txt
```

Use the actual collector rules/package/build identity; `--analyzer-revision` selects a recorded build revision when
present. There is no lexical “latest rules” policy. An incident that these rules have not analyzed yet is shown with
the newest analysis by other rules, so an open incident stays visible after an upgrade. So does a finding, as long as
these rules couldn't judge its check for the same read. Changes come from the configured rules only. `--history-from`
is a retained-publication lower bound, not a complete-history assertion.

Generation opens the configured original-evidence root through the existing bounded evidence session and validates
the actual namespace. Contract, schema and store IDs are embedded in the functions/views; operators do not enter
those values for each query. No deployment is performed. ClickHouse helpers explicitly use SQL SECURITY INVOKER; existing underlying read permissions remain required. Hidden binding values are convenience, not an authorization boundary. Apply the returned script explicitly to the same existing
warehouse database using its deployment permissions, after the normal `collect schema` assets. JSON output also
contains the binding, store-owned executable script, commands, ordinary parameterized examples and an importable operator dashboard/paused alert pack. See [the operator pack](operator-pack.md). Only the named helper functions/views are replaced by explicit deployment. No landing table, cloud service or telemetry source is added.

The namespace view is dynamic. New published resources become visible without regenerating a database roster.
Its publication, batch membership, exact row-count, conflict, owner and reference checks use the same renderer as
the existing resource-scoped views. Existing scalar-resource queries keep their policy. These server-side views
preserve logical eligibility; the EvidenceService remains the owner of cryptographic original/EOF authentication
when a person or agent opens an incident.

A range that was delivered twice counts once. If its copies differ in any column, nobody knows which of them is right,
so no view shows the range. Only copies in the same archive are compared: a row with another contract, recovery store or
schema belongs to somebody else's, so it hides nothing here.

## What is wrong here, and who is responsible

One query answers this for a database and a window. It returns incidents and findings alike, the worst first:

```kusto
PilotAnswers("Orders production", ago(1d), now())
| project Rank, Kind, Title, Headline, Sql, SqlKind, AttributionStatus, QueryIds, PlanIds, Confidence, Shares, SharesOverDay, Waiting, Action
```

```sql
SELECT Rank,Kind,Title,Headline,Sql,SqlKind,AttributionStatus,QueryIds,PlanIds,Confidence,Shares,SharesOverDay,Waiting,Action
FROM PilotAnswers(resource='Orders production', window_from=now64(9,'UTC')-INTERVAL 1 DAY, window_until=now64(9,'UTC'));
```

`Kind` says whether the row is an incident or a finding. All other columns mean the same in both:

| Columns | What they say |
|---|---|
| `Title`, `Summary` | What happened, and to whom |
| `Headline`, `ResponsibleParts`, `AttributionStatus` | Who or what is responsible, and how far that is known |
| `Sql`, `SqlKind`, `QueryIds`, `PlanIds` | The statement to look at first, without its values, and what it is in this case: `responsible`, `supported`, `supported-batch` (the text is a whole batch, and nobody knows which of its statements it was), `possible`, `in-ring` or `in-ring-batch` (it waited for others that waited for it, as in a deadlock, and nobody alone is responsible), `in-line` (it waited itself, and the others stood in line behind it, so it isn't responsible), `suffered`, `current` or `previous` |
| `Confidence`, `ConfidenceReasons`, `Caveats` | How sure the answer is, why, and what isn't known |
| `Shares`, `SharesOverDay`, `Waiting`, `Score` | What it cost, in the newest hour that was measured and over the last day. A share has both numbers that it comes from |
| `Claims` | The sentences about the cause. Each says whether it was observed, is supported or is only a hypothesis |
| `Action`, `Fix`, `Verification` | What to do, and how to see that it helped |
| `Participants`, `WaitEdges`, `SharedWaits` | Everybody who took part, with and without SQL, and who waited for whom |
| `SeenFrom`, `SeenUntil`, `Readings`, `IsOpen` | When it was seen, in how many readings, and whether it goes on |
| `ConfiguredRules` | Whether the rules of this installation gave the answer |
| `Rank`, `Cases` | The place of the case, and how many there are in all |

A case is returned once, with its last revision. The function returns the worst 50 cases, so `Cases` can be larger than
the number of rows. An incident that began before the window belongs to it as long as it goes on. If nothing new was
saved about it for 7 days, it is no longer found.

In ADX, if a publication announces incident rows that are missing, the missing rows could change any earlier
incident in that database. The answer omits those earlier states until a newer observation confirms them.
Findings stay visible.

After an update, an incident keeps the answer of the earlier rules until the new ones have read it, and
`ConfiguredRules` is false for it. A finding keeps its earlier answer until an analysis of the same read by the new rules
could judge its check. If that one finds nothing, the finding is gone. If it lacked something that the check needs, the
earlier answer stays. An analysis of another read changes nothing about it.

A text that isn't known, such as `Sql`, is empty in ADX and `NULL` in ClickHouse.

`State` is `rows-missing` if a case is known and its row isn't complete. No rows at all mean that nothing was found only
if `PilotStatusNow` says `observed` for this database.

`PilotAnswersAt` takes the clock as a fourth argument, `asof`, for a read that can be repeated.

## Routine resource-and-window queries

After the operator installs the namespace-bound script, normal diagnosis reads use an approved human label and a
UTC window. The wrapper supplies the current warehouse query clock as `asof`; there are no contract/store/schema
IDs or repeated interpretation-clock arguments to enter:

```kusto
PilotIncidentsDuring("Orders production", ago(1h), now())
PilotFindingsDuring("Orders production", ago(1h), now())
PilotChangesDuring("Orders production", ago(1h), now())
PilotStatusNow("Orders production", 30m)
```

```sql
SELECT * FROM PilotIncidentsDuring(resource='Orders production',
    window_from=now64(9,'UTC')-INTERVAL 1 HOUR, window_until=now64(9,'UTC'));
SELECT * FROM PilotFindingsDuring(resource='Orders production',
    window_from=now64(9,'UTC')-INTERVAL 1 HOUR, window_until=now64(9,'UTC'));
SELECT * FROM PilotChangesDuring(resource='Orders production',
    window_from=now64(9,'UTC')-INTERVAL 1 HOUR, window_until=now64(9,'UTC'));
SELECT * FROM PilotStatusNow(resource='Orders production', max_age_seconds=1800);
```

These wrappers call the existing published eligibility, exact incident-head and family projection owners. They do
not reinterpret raw telemetry, join current database names or infer a cause from SQL text. Existing explicit-`asof`
functions below remain useful for a reproducible historical read. The wrapper's current `asof` permits a later
resolved revision to suppress an older active alert, even when the requested window is historical.

### Query Store counters

The collector reads each Query Store interval several times, and every read publishes all counters of the interval
again. Adding up the rows of `CulpritQueryRuntimeV1` therefore counts the same executions more than once. Choose by
where the database runs:

- **Azure SQL Database:** use the helpers below. They count one read of each interval, the newest one, and give totals.
- **SQL Server on a machine, Azure SQL Managed Instance and Amazon RDS:** the helpers list the intervals but give no
  total. A database there can be restored or replaced under the same name, and a read doesn't say which one it saw. The
  rows of every read are in `CulpritQueryRuntimeV1Rows`.

`PilotQueryStoreIntervalsDuring` lists the intervals, `PilotQueryStoreRuntimeDuring` has their runtime rows and
`PilotQueryStoreWaitsDuring` their wait rows. All three take a label and a window, like the helpers above. A window
contains the intervals that start in it, so two windows next to each other never share one.

A total doesn't show which intervals it leaves out. Print it together with their number:

```kusto
declare query_parameters(resource:string,window_from:datetime,window_until:datetime);
let Total=toscalar(PilotQueryStoreRuntimeDuring(resource,window_from,window_until) | summarize sum(Executions));
PilotQueryStoreIntervalsDuring(resource,window_from,window_until)
| summarize IntervalsCounted=countif(RuntimeIncluded),
    RowsMissing=countif(State == "rows-missing" and not(RuntimeIncluded)),
    Ambiguous=countif(State == "ambiguous"),
    NotPublished=countif(State == "not-published"),
    DatabaseNotIdentified=countif(State == "database-not-identified")
| project Executions=iff(IntervalsCounted == 0,decimal(null),Total),IntervalsCounted,RowsMissing,Ambiguous,NotPublished,DatabaseNotIdentified
```

```sql
SELECT if(IntervalsCounted=0,NULL,(SELECT sum(Executions) FROM PilotQueryStoreRuntimeDuring(resource={resource:String},
    window_from={window_from:DateTime64(9, 'UTC')},window_until={window_until:DateTime64(9, 'UTC')}))) AS Executions,
    countIf(RuntimeIncluded) AS IntervalsCounted,
    countIf(State='rows-missing' AND NOT RuntimeIncluded) AS RowsMissing,
    countIf(State='ambiguous') AS Ambiguous,
    countIf(State='not-published') AS NotPublished,
    countIf(State='database-not-identified') AS DatabaseNotIdentified
FROM PilotQueryStoreIntervalsDuring(resource={resource:String},
    window_from={window_from:DateTime64(9, 'UTC')},window_until={window_until:DateTime64(9, 'UTC')})
```

`State` says why an interval is left out:

| `State` | Meaning |
|---|---|
| `complete` | Every published row is there. |
| `rows-missing` | The table no longer has every row of the newest read. The helpers don't fall back to an older read or add up a part. |
| `ambiguous` | The reads disagree on the bounds of the interval, come from two collector queues, or have the same position. |
| `not-published` | Rows have arrived, but no read of the interval is published yet. |
| `database-not-identified` | The reads can belong to different databases under one name. |

`RuntimeIncluded` and `WaitsIncluded` say whether the rows of the interval count. An interval can miss wait rows and
still have all of its runtime rows. `WaitCapture` says whether Query Store recorded waits at all; `unavailable` also
means that this read couldn't use them. The next read may, but no read is added for the waits alone, so they can stay
missing. `CollectedUntil` says how recent the counters are. The archive in the application follows the same rules, with
one difference: waits that arrived before a read gave up on them count there as a lower bound, marked as incomplete.

An hour that isn't listed is unknown, not quiet. Compare the number of intervals with the hours of the window.

On ADX, the cost depends on how far back the window starts, not on its length, because a read can be published at any
time after its interval. To try the ADX functions before you install anything, run the
`query-store-interval-standalone`, `query-store-runtime-standalone` and `query-store-wait-standalone` entries of the
JSON output. Each is one read-only query that needs only the tables.

On ClickHouse, ask for at most 14 days at a time. One day takes about two seconds and 14 days about six, measured on
2026-12-24 in a container with two cores and the counters of five databases. Allow the query 30 seconds and 256 MiB of
memory. For a longer period, add up windows next to each other; they never share an interval.

The JSON asset output includes the closed `incident-window`, `finding-window`, `change-window`,
`recorded-incident-alert-window`, `query-store-interval-window`, `query-store-runtime-window`,
`query-store-wait-window`, `query-store-executions` and `evidence-availability-alert` pack entries. Their values are externally bound
query parameters; user labels never become identifiers or substituted SQL/KQL. For example, the incident pack is:

```kusto
declare query_parameters(resource:string,window_from:datetime,window_until:datetime);
PilotIncidentsDuring(resource,window_from,window_until)
```

```sql
SELECT * FROM PilotIncidentsDuring(resource={resource:String},
    window_from={window_from:DateTime64(9, 'UTC')}, window_until={window_until:DateTime64(9, 'UTC')});
```

Bind these three product inputs through the warehouse client's parameter API. The wrappers for a time window select by
the time that a row is about, and return `PublicationTimeKnown=false`. Only the wrappers for alerts select by the time at
which something arrived in the warehouse. They return `PublicationTimeKnown=true`, with that time in `ArrivedAt`. Original observation bounds,
`InterpretationRecordedAt` and the incident's original recorded clock remain distinct. Status now also retains the
interpretation clock separately from the original-input clock used for staleness; a fresh reanalysis never refreshes
that original clock. The time of arrival is never shown as the time of an incident or a finding.

The normal alert pack reads recorded answers through the same current-head/first-observation guards. The window means
"arrived within" and not "happened within", so an incident that a delivery held back for hours is told when it arrives.
The pack keeps native lifecycle and enrichment separate, and retains an available original Query Store interval alongside the acquisition and recorded clocks:

```kusto
PilotRecordedIncidentAlertsDuring("Orders production", ago(5m), now())
```

```sql
SELECT * FROM PilotRecordedIncidentAlertsDuring(resource='Orders production',
    window_from=now64(9,'UTC')-INTERVAL 5 MINUTE, window_until=now64(9,'UTC'));
```

Each row says which statement to look at first. `SqlKind` says what that statement is in its case, so print it with the
statement: one that only waited has `suffered` and isn't the cause. Of a deadlock the row has the statement of one of
those who waited for each other, with `in-ring`. `Participants` and `WaitEdges` have all of them.

In an existing alert system, use a positive row count as a recorded-incident notification and retain deduplication
state using `TargetId, OriginalScopeId, OriginalSource, EpisodeId, ControllerVersion`. Do not reset this key for a
new interpretation, rule version or revision. This is not proof of a new outage or its onset. An incident that was over
before it arrived is reported once, with `IsOpen` set to false. The separate evidence-availability pack calls `StatusNow` and raises an alarm for late reads and for stale,
ambiguous, missing-rule and missing-publication states. A query failure also requires availability handling; no rows
alone means neither health nor recovery. No alert runtime, acknowledgement store or automatic remediation is added.

## Browse by an approved recorded label

ADX:

```kusto
PilotResources(now())
PilotStatus("Orders production", now(), 30m)
PilotIncidents("Orders production", ago(1h), now(), now())
PilotFindings("Orders production", ago(1h), now(), now())
PilotFindingHistory("Orders production", ago(1d), now(), now())
PilotWarnings("Orders production", ago(7d), now(), now())
PilotChanges("Orders production", ago(1h), now(), now())
PilotIncidentHistory("Orders production", ago(1d), now(), now())
```

ClickHouse:

```sql
SELECT * FROM PilotResources(asof=now64(9));
SELECT * FROM PilotStatus(resource='Orders production', asof=now64(9), max_age_seconds=1800);
SELECT * FROM PilotIncidents(resource='Orders production', from=now64(9)-INTERVAL 1 HOUR,
                            until=now64(9), asof=now64(9));
SELECT * FROM PilotFindings(resource='Orders production', from=now64(9)-INTERVAL 1 HOUR,
                           until=now64(9), asof=now64(9));
SELECT * FROM PilotFindingHistory(resource='Orders production', from=now64(9)-INTERVAL 1 DAY,
                                 until=now64(9), asof=now64(9));
SELECT * FROM PilotWarnings(resource='Orders production', from=now64(9)-INTERVAL 7 DAY,
                           until=now64(9), asof=now64(9));
SELECT * FROM PilotChanges(resource='Orders production', from=now64(9)-INTERVAL 1 HOUR,
                          until=now64(9), asof=now64(9));
SELECT * FROM PilotIncidentHistory(resource='Orders production', from=now64(9)-INTERVAL 1 DAY,
                                  until=now64(9), asof=now64(9));
```

The resource argument is an exact recorded connection alias, or an explicitly approved database display name.
It must select exactly one native resource in this namespace/history. Reused or ambiguous labels return
`ambiguous-label` in Status and no selected incident/alert. Empty Gold outputs still expose the canonical header's
approved alias/environment/optional database name and output coverage. An absent name remains unknown; it is never
filled from a target, endpoint or current connection. Resource IDs are internal selection keys; source/member/epoch
scope remains independent in returned rows. Caller labels are database-supplied claims, not service/team ownership.
`Resources` has one row for each database, with what its newest analysis says about it.

Incidents first select the greatest exact controller revision within each original target/source/scope/episode and
controller version, across all interpretation versions. Each revision then appears once, however many versions of the
rules analyzed it. It shows the analysis by the configured rules. If there is none, it shows the newest one by other
rules. `ConfiguredRules` says which of the two it is. `OtherAnalyses` counts the analyses that are not shown and
`OtherRulesVersions` names their rules. The views only choose a row and don't compare results. When Culprit opens an
incident, it says whether the other analyses agree. The functions and views whose names end in `Rows` keep a row for
every analysis. An analysis that was stored twice with different content shows nothing: Status then counts the
incident in `UnselectedIncidentHeads` and reports `head-interpretation-unavailable`. A newer revision is never given
up for an older one with an analysis by the configured rules. Resolved heads remain readable, and IncidentHistory
retains original revisions.

If an analysis is published and some of its incident rows are missing, the missing ones may say that an incident ended.
So nothing is shown of the incidents of that database whose newest state isn't newer than that analysis. A state that a
later analysis confirms is shown again.

Findings lists each cause once, with what the newest analysis in the window says about it. A cause that an hourly
analysis finds again is therefore one row a day and not 24. FindingHistory has every row, so filter it by `CaseId` to
see how a cause developed. If several analyses judged the same read, only one of them counts in both. An answer about a
window shows the worst reading of a cause instead, and so do NewHighFindings and NewRegressions, which go by
[arrival](#alerts-over-recorded-answers). They first apply their conditions, so a finding that was high for an hour
doesn't disappear when the next analysis grades it lower. FleetSummary counts causes.

Warnings lists the findings about something that isn't an incident and may become one, such as a file that will be full
in three weeks. Each has one row for the whole window. `Outlook` says why it's a warning, with its numbers. `FoundSince`
and `FoundOnDays` say how long it has been so, and `StillFound` is false when a newer analysis ran the same check with
everything it needs and no longer found it. A warning never starts an incident and sends no notification. An alert can
use `WarningsDuring`.

An answer about an hour belongs to the windows that have a part of that hour, however late the collector read it. An
hour that ended when the window begins belongs to the one before.

Window filters use explicit original UTC capture/interval/controller-recorded bounds, not native offset-free
first/last labels or synthesis arrival. Time selects candidates; it never establishes a cause. Findings and changes
retain independent original populations, scopes, windows and interpretations; they are not pooled into database
rates or a single cross-capture finding lifetime. Full typed Details accompanies the convenient developer fields.
A missing headline, client, query text or fix remains unavailable; string presence columns preserve native-null
semantics in ADX.

Incidents and findings say who or what is responsible in the same columns. `AttributionStatus` says how far that is
known: `unestablished`, `actor-only`, `candidates-only`, `narrowed`, `part-confirmed` or `statement-confirmed`. A
deadlock has `ring`: everyone in it waited for the next one, so nobody alone is responsible.

| Column | What it holds |
|---|---|
| `Headline` | One sentence that names who is responsible, or says that nobody knows it. Only an incident has it, because the title of a finding says it |
| `Confidence`, `ConfidenceReasons` | How sure the answer is, and why |
| `Claims` | Each sentence about the cause with its kind: `observed` was seen in the originals, `supports` speaks for a cause, and `hypothesis` is only possible. A hypothesis changes neither the status nor the score |
| `Score` | Orders cases by how much they matter, from 0 to 100 |
| `Waiting` | How many requests of an incident waited at once, and how long the longest had waited |
| `Shares` | Which part of the recorded work a statement did. Each share has both amounts, its time and the number of runs. If `also_in_callers` is true, the same work also counts for the statements that call it, and shares can add up to more than all |
| `SharesOverDay` | The same over the hours of the last day that were read as a whole. `periods` says how many of the `expected_periods` they are. It is empty if only one hour was read |
| `Participants` | Each session, transaction or measured statement, the most important first: its roles, its client, what each reading saw of it, and its statements. A statement of the kind `responsible` has a proof. One of the kind `supported` has a reason and may be responsible. `suffered`, `current` and `previous` only say what ran |
| `WaitEdges` | In an incident, who waited for whom, how long, for which kind of lock and on which object |
| `SharedWaits` | In an incident, how many requests waited for one page or lock at one moment, by wait type |
| `ResponsibleParts` | What is responsible without being a statement: a job, a setting, a schema change, maintenance or a limit |

Every proof and every reason names its `evidence`, the rows that show it. A poll shows who waited for whom. Which
statement took the lock is asked right after it, and that answer is in no row. The proof then has `said_in`, the read in
which the server said so. This query opens it with the value of `said_in.capture.observation_id`:

```kusto
CulpritPublishedRangesV1
| where ObservationId == "the value of observation_id"
| project CollectedFrom, CollectedUntil, Locks = SourceDescription.observation.data.locks
```

## Alerts over recorded answers

The window of an alert means "arrived within" and not "happened within". What an outage of the archive, the warehouse or
the collector held back is therefore told when it arrives, however late that is, and `SeenFrom`, `SeenUntil`,
`OriginalObservedFrom` and `OriginalObservedUntil` say which time it is about.

The first arrival counts within the configured contract, recovery store and schema. An update can analyze the same
read with different rules or deliver the same range twice. Neither repeats an alert that was already reported here.
A copy in another archive cannot suppress it. If the first analysis of a read couldn't see the case, the later
analysis that can is news. A replacement that arrives after a finding alert's window closes cannot erase that alert.
Only a complete analysis with consistent copies counts as arrived. A retry or restart sends the same rows for the
same range. If a manual change to the tables creates a conflicting copy, the views hide that analysis. A later
analysis can then announce the same case again.
Rows whose time of arrival isn't known, such as those from before the upgrade to 0.7.4, count as having arrived long ago.

- **An incident** is told once, however late it arrives.
- **An incident that was over in a moment**, such as a deadlock or a failed job, is told once too, unless it happened more
  than 24 hours before it arrived. If it was too old and happens again, it's told then. `SeenFrom` and `SeenUntil` say when
  it happened for the first and for the last time. If the server gives no time in UTC, they say when Culprit read it.
  `Happened` says how many `times` it happened within this incident and the `last` time as the server gives it. All
  incidents about the same trouble have the same `trouble.key`, and `trouble.is_deadlock` tells whether it is a deadlock.
  `culprit collect notify` takes this column as `happened`.
- **An incident that goes on in another one** isn't over. A shortage of a whole server that a database saw first goes on
  in the incident of its server. `IncidentWindow` and `IncidentHistory` then have the ID of the other incident in
  `GoesOnIn` and its connection in `GoesOnAt`. If both arrive within one window, only the other one is told. If the first
  one was told before, the other one is still news: whoever got the first alert has to hear where it goes on.
- **A serious finding** is told again only if its severity rises, or if nobody found it for 24 hours. The analysis has to
  have all inputs that it chose. A read that is older than 24 hours when its analysis arrives raises nothing.

`NewDeadlocks` lists the single deadlocks that arrived, by the same 24 hours. It is a table and no alert: each deadlock is
an incident too, and a second alert would tell it twice.

The answers and the views for a time window have what is too old for an alert.

`NewIncidents` finds the first record and shows the latest revision and interpretation that had arrived by `asof`.
If the analysis had only a part of its
inputs, it's told all the same, and `InputReadComplete` and `ContextIssues` say so. The returned cause and action may
change later without creating a new alert:

```kusto
PilotNewIncidents("Orders production", ago(5m), now(), now())
```

```sql
SELECT * FROM PilotNewIncidents(resource='Orders production', from=now64(9)-INTERVAL 5 MINUTE,
                               until=now64(9), asof=now64(9));
```

If the first record of an incident is missing, or its copies contradict each other, the incident can't be told.
`HeldBackIncidents` lists those since a time that you choose, with their database, the title of the earliest record and
the reason. The pack has the query `held-back-incidents` for it, for the last 24 hours.

`NewIncidents`, `NewHighFindings` and `NewRegressions` return at most ten rows, the worst first by `Rank`. `Cases` says
how many there are in all, so a message can say "and 37 more". `IsOpen` is false if an incident is over: then print
`SeenFrom` and `SeenUntil`, and otherwise "since" with `SeenFrom`.

Each evaluation should look back further than the time since the last one, because a row can become visible some seconds
after its time of arrival. Configure the existing alert system to retain state/deduplicate by
`TargetId, OriginalScopeId, OriginalSource, EpisodeId, ControllerVersion`. `FirstRecordedObservation` says when Culprit
found the incident, and `SeenFrom` since when it goes on. They are far apart if the collector couldn't diagnose for a
while. A restored warehouse can give its rows a new time of arrival, so pause the alerts until a restore is through.
Do not dimension by AnalysisId, synthesis RecordedAt, rule version or each new Revision. A stateless webhook over overlapping windows can repeat any query result; the query is not an alert
acknowledgement store. First collector observation is not proven outage onset. A replayed or backfilled read that was
analyzed before is no news, and one that never was is told once with its own time.
Before applying time or interpretation filters, the same original-consistency helper checks each retained revision's
identity, reference, lifecycle and collector-recorded timestamp. Conflicting revision1 interpretations withhold novelty;
a later unique active head cannot choose a convenient first clock or receipt. `first-observation-unavailable` and
`UnavailableFirstObservations` expose an absent, unknown or conflicting first observation through Status, while a
consistent current head remains separately readable. If revision1 is no longer retained, no novelty is manufactured.
No query-only finding is promoted to an outage.

Run a separate evidence-availability alert:

```kusto
PilotStatus("Orders production", now(), 30m)
| where State !in ("observed","partial","no-longer-read") or array_length(LateSources) > 0
```

```sql
SELECT * FROM PilotStatus(resource='Orders production', asof=now64(9), max_age_seconds=1800)
WHERE State NOT IN ('observed','partial','no-longer-read') OR notEmpty(LateSources);
```

It raises an alarm if something that Culprit should have is missing. [The operator pack](operator-pack.md) says when a
read is late, and has the same alarm for all databases.

`Status` gives one row for each database, and `State` is one of these:

| `State` | What it means |
|---|---|
| `observed` | Every read that this database regularly has was judged in time, and none was cut short |
| `partial` | Something is missing: `LateSources` names the reads that are late, `UnjudgedSources` those that no analysis has judged in time or as a whole |
| `stale` | No read of this database was judged in time |
| `no-longer-read` | Nobody has read this database for more than 7 days |
| `no-published-analysis` | The database has no analysis |
| `rules-unavailable` | The newest analysis is from other rules than those of this installation |
| `incomplete-output` | Rows of the newest analysis are missing |
| `head-interpretation-unavailable`, `first-observation-unavailable` | An open incident can't be shown, or its first record is missing |
| `unknown-label`, `ambiguous-label` | The name fits no database, or more than one |
| `unknown-clock`, `clock-boundary`, `invalid-max-age` | A time is missing or lies after `asof`, or the age that you passed isn't above zero |

`ChangesJudgedAt` says when changes were last judged. A list without changes says something only up to then.

`ActiveIncidents` and `UncertainIncidents` count the open incidents that can be shown, and `UnselectedIncidentHeads` those
that can't. An incident of which nobody has read anything for 7 days no longer counts as open, because nobody would ever
say that it ended. `IncidentsWithoutNews` says how many of those there are, and `OldestNewsAt` when the oldest one was last
seen. Its newest state stays in the views for incidents. `FleetSummary` has the same numbers, except
`UnselectedIncidentHeads`.

Each read counts by the time at which the database was read, not by the time of the analysis or of its arrival, so an old
read that is analyzed again never looks new. `observed` doesn't mean that the database is healthy, or that the whole
fleet is covered. `OutputCoverage`, `Counts`, `ContextIssues` and the bounds of the reads stay visible even
when all output counts are zero. No rows from a finding/incident query is never a healthy verdict. Pipeline outages,
permission failures and retention gaps require their own availability handling. Ingestion/batching latency and
warehouse read/alert cost need deployment-specific validation; these examples assert no production SLO.

Primary syntax: [Kusto stored functions](https://learn.microsoft.com/en-us/kusto/query/functions/user-defined-functions),
[ClickHouse parameterized views](https://clickhouse.com/docs/sql-reference/statements/create/view#parameterized-view),
and [ClickHouse window functions](https://clickhouse.com/docs/sql-reference/window-functions). Deployment/runtime
validation is separate from asset generation; no actual warehouse execution is implied by this documentation.


The convenience clock is a warehouse selection clock only. Kusto documents that `now()` is fixed within a query;
ClickHouse documents `now64` as a query-analysis constant, with an explicit UTC zone here. Neither is an observation
of the source database. See [Kusto now](https://learn.microsoft.com/en-us/kusto/query/now-function),
[ClickHouse now64](https://clickhouse.com/docs/reference/functions/regular-functions/date-time-functions#now64),
and [Kusto query parameters](https://learn.microsoft.com/en-us/kusto/query/query-parameters-statement).
