# Culprit — design

Culprit connects to a database and tells you, in plain language, what is making it slow and what to do about it. It ships as a desktop app (Tauri + React) and a CLI (`culprit`) built on the same Rust core, so a coding agent sees exactly what a person sees.

## Principles

1. **Connect → answers.** The first screen after connecting is the dashboard: what needs a look, most urgent first, each tile a plain sentence with the ranked findings one keystroke away (`2`). Never a schema tree. A scan reads only statistics views and finishes in seconds.
2. **Human first, numbers second.** Every finding opens with one sentence a non-DBA understands, then the evidence.
3. **Rank by impact.** Order by severity, which weighs the share of database time with the time behind it, then by that share (or the resource the finding wastes), never by how many warnings fired.
4. **Every finding has a next step.** Evidence → Fix → Verify. Distinguish needs attention, optional improvements, information and history. Only the first two count as opportunities or alerts; information and history remain available without asking for a database change.
5. **Safe on production by construction.** Read-only sessions, short timeouts, nothing that executes user queries without an explicit, per-action confirmation.
6. **Agent-first.** Everything the app shows, the CLI prints as stable JSON with stable IDs. Agents reference connections by name and never see credentials.
7. **Fast.** Window on screen in < 300 ms, last scan rendered instantly from disk, fresh scan in < 5 s, every interaction < 100 ms, keyboard for everything.
8. **Honest.** Each finding states its confidence and the data window it is based on ("Query Store, last 7 days"). Missing permissions or features are shown as locked checks with the exact fix, never as silence.
9. **Find the cause developers can fix.** Apply this to every signal: connect the symptom to evidenced queries, transactions and resources, then a code or database change and verification. Distinguish established causes, supported explanations, candidates and unknowns. A waiting query is affected; it is not automatically the owner or cause. When the source cannot establish attribution, say what evidence is missing and give a bounded next step.

Temporary-resource counters keep their native meaning: block traffic, internal-table counts and used-space observations are separate facts. They remain informational without evidence of delay or a cause. The app does not estimate spill time from disk speed, size memory from average writes, or hide a separate sort/large-result finding because a query also recorded temporary work.

## Who it is for

| Who | Job | Where they start |
|---|---|---|
| App developer | "What's the low-hanging fruit in alpha before we ship?" | Dashboard → Findings |
| On-call engineer | "The API is slow right now. What is the database doing?" | Live |
| Coding agent | "Did my migration or query make things worse? What should I index?" | `culprit scan --json`, `culprit explain` |

## Information architecture

```
Connections (start)
├─ Connection workspace
│  ├─ Dashboard  the database at a glance; where it opens     (1)
│  ├─ Findings   ranked opportunities + finding detail      (2)
│  ├─ Queries    workload explorer + query detail + plan     (3)
│  ├─ Live       sessions, blocking chains, waits           (4)
│  ├─ Schema     table and index health (not a browser)      (5)
│  └─ Editor     SQL, explain, run, compare plans            (6)
├─ Archive workspace
│  ├─ Estate triage
│  └─ Raw publications
└─ Tools
   └─ Plans      open, paste and compare plans               (7)
⌘K command palette reaches every view, finding, query, table and action.
```

The sidebar has one switcher at the top that names what is open, a connection or an archive. Its menu lists both,
then **Manage connections…** and **Add an archive**. Below the search, the nav shows only the open workspace's views:
a connection's six views or an archive's two modes. The **Connections** and **Archives** lists follow. Their headings
stay fixed while the list scrolls and fades at its edges; each has a quiet **+**. Plans sits under **Tools** at the
foot, beside the update offer and a **Settings** button whose popover holds the theme and the language. A nav row shows
its name and, where it has one, a count; its key is in the tooltip. Opening a connection leaves an open archive.
Plans and the connections page keep the open workspace.

## Visual system

One look everywhere, so a screen reads as facts rather than as text. `app/src/test/design-rules.test.ts` enforces the
token rules below, so a stray size or a domain import fails `bun test` rather than a review.

- **Type.** Six sizes from `styles/design-system.css`: caption 11, meta 12, body 13, lead 15, title 18 (one per view)
  and metric 22 (big numbers only). Weights are 400, 500 and 600. Uppercase only for labels of three words or fewer,
  never for a sentence. Corner radii are `--r-xs`, `--r-sm`, `--r-md` and `--r-lg`.
- **One owner per rule.** The plan viewer also ships on its own, so `packages/culprit-plan-viewer/src` owns how a plan,
  a comparison and a deadlock look (`styles.css`) and the buttons, tags and segmented controls it shares with the app
  (`controls.css`). The app imports both and only places the viewer in its screens; the same test fails when it defines
  one of their selectors again. `theme.css` holds the colours and sizes of a viewer without the app around it.
- **The kit.** `app/src/components/ui/` holds the generic parts: `Dialog`, `Menu`, `Popover`, `InfoTip`, `Pager` with
  `usePage`, `Id`, `When`, `TimedText`, `ReadPeriod`, `StatePanel`, `TestResult`, `Spinner`, `BusyLabel`, `AboutFold`
  and `TagDetails`. They know nothing about reports, engines, the store or the views; each keeps its CSS beside it.
  Feature components live with their view and import their own stylesheet. Every modal is a `Dialog`: centred
  (`sm` to `xl`) or a full-height `side` sheet beside what it inspects, and with `layout="fill"` when the content keeps
  its own bars and scrolling region (tabs, an inspector). Only the command palette has its own overlay.
- **Evidence panels.** One source of evidence is one `EvidencePanel`: a header row (title, a coverage tag only when the
  read fell short, a count), the lead sentence, the data a page at a time. Where it came from, its scope and period and
  what it cannot tell sit one fold down in **About this data**, which is absent when there is nothing to say. Pages
  that list many sources fold each panel to its header row.
- **Times and ids.** Times read as people say them ("today 8:45 PM"), the exact recorded value in the tooltip. An id is
  a small chip that copies it; a query is named by what it does (`queryLabel`: verb · table · predicate), not by id.
- **Copy.** Lead with the number or the state, then one plain sentence. Say "database time" in prose. Titles and lead
  sentences avoid "native", "establish" and "retained"; caveats and method go behind ⓘ or **About this data**, never
  in a headline. Say each fact once per screen.

## Screens

### Archives

An archive is a workspace like a connection: saved archives are listed in the sidebar, and **Add an archive** on the
connections page or in the switcher adds one. With no archive open, the Archives page (⌘K, *Archives*) uses the
Plans welcome card to introduce incident investigation, show the supported stores and open a saved archive or add one.
An open archive has one toolbar: its time range, one primary action, and Remove. A typed form selects
the warehouse, original-evidence location and independent credentials. Select a published database observation,
then a UTC time to inspect retained incident evidence and history. Acquisition bounds and native clocks stay
distinct. An incident says how far its cause is known, then lists who and what took part. Each participant keeps its
client, what it waited for, and its statements with a sentence that says what the SQL may be used for: a statement that a
blocking session ran at that moment is never shown as the cause. Coverage and participants start folded.

A pinned window is compared with another one. A finding counts as new or gone only when every published analysis of the
other window was read and no collected query history in it is without an analysis. Otherwise the finding may still be in
the data that nobody has analyzed, and the window says how many intervals that is. Its check must also have had what it
needs in the other window. The comparison says how many findings it couldn't compare for that reason.

Archive navigation preserves the last native workspace without displaying its scan controls, report results or
unqualified command-palette actions. Leaving the view or changing the archive, time or language cancels its owned
read; late results cannot replace a newer selection. Archive errors offer no live-database fallback.

### ClickHouse node health and query plans

Health shows the latest completed minute of node CPU, resident memory, running queries and replication backlog when recorded. Selecting a measurement opens its history with the native range and peak. Disk capacity keeps its own capture time. Source coverage and exact native rows are available under **Collection details**, with incomplete coverage visible while folded.

The Queries plan tab follows the selected statement. A new selection waits for an active plan lookup to settle, skips intermediate selections, and can retry brief contention before admission. A failed lookup keeps its reason and retry action. ClickHouse plans are current estimates for eligible reads. Index pruning shows the part and granule counts supplied by the engine.

For a recorded query incident, the fleet collector attaches an automatic focused capture to its original evidence. Archives can show individual memory samples and spill counters. Distributed worker searches use the members the investigator selects and show coverage for each member. The coordinator and workers keep their own clocks and measurements.

### Connections

- Recent connections use cards with a clear identity, product/database and endpoint, then the saved report summary. Scan age and connection settings occupy a separate footer. The main card button opens the connection; settings do not trigger it. Cards use two columns when space permits and one on narrower panes. Environment colour remains explicit (production red, staging amber, development blue, local green).
- **Engine first, then one input**: pick SQL Server, PostgreSQL, YugabyteDB, MySQL / MariaDB or SQLite (the last one picked is picked again). A server takes a pasted connection string — `postgres://`, `yugabyte://`, `mssql://`, ADO (`Server=…;Database=…`), JDBC, or a bare host — and shows what it read; SQLite takes the file, chosen in the system's dialog. The pick settles only what the text leaves open (a bare host, an ADO.NET string); a text that names another engine switches the pick and says so, and a connection string pasted before anything is picked picks its own engine. YugabyteDB also accepts a PostgreSQL URL without changing the selected provider: YSQL speaks the same protocol. Extra fields (user, password) appear only when the string lacks them. Changing the engine or connection text clears those extra fields. Changing the user or SSH route clears the separately entered password. Enter connects, Escape cancels.
- Auth: password, Microsoft Entra ID (Azure CLI token, no secret stored), Postgres `.pgpass`.
- Server connections offer an optional **SSH jump host** checkbox below the credentials. Enabling it reveals a host or OpenSSH alias; identity file and port stay in a secondary disclosure. Saved cards expose the same settings through **SSH**, including cloud-discovered connections. Testing uses the draft route and existing database credentials without saving it. Saving or removing a route preserves the database address, authentication and reports. SQLite has no SSH controls.
- Loopback addresses through SSH refer to the remote machine. Their suggested names omit `-local`; an unclassified SSH connection defaults to production confirmations. Explicit environment choices always take precedence. Environment hints use the parsed endpoint and database, never passwords in the pasted string.
- The database type and connection string share a row, stacking only when space is limited. A searchable dropdown shows provider logos in a bounded list; Arrow keys and Enter select, Escape closes the list, and Tab moves to the connection field. A pasted connection string can still select its own engine.
- Engine badges show the provider's logo with a separate environment dot. The app and website bundle the same transparent SVG assets locally. Product identities, including MariaDB and TimescaleDB, come from the core engine specifications.
- **Connection security** is part of new and saved connections. A new connection reads TLS options from the pasted string and shows the effective provider default when none are supplied; an explicit choice in the controls takes precedence. Supported TLS modes, certificate authorities and certificate-trust controls come from the engine facts. SQL Server uses its encryption and trust settings; PostgreSQL, YugabyteDB and MySQL/MariaDB use their native modes. SQLite explains that TLS does not apply to a local file. Token authentication requires verified TLS, and unsupported weaker choices are disabled.
- A saved card shows its name, product, endpoint, latest finding and when it was scanned; its footer keeps the **Agents** chip and one **⋯** menu with Rename, Set password, Query log, SSH jump host, **Edit connection** and Remove. Every saved connection has **Edit connection**, including imported and cloud-discovered connections. Its dialog shows the database identity and existing credential availability, and edits the environment and security policy. Test uses the draft with saved credentials without writing it. Save updates only those settings, retaining the database endpoint, credentials, SSH route and reports. Cancel discards the draft; editing or closing cancels a pending test. Rename stays a separate action. TLS errors in either form offer **Configure TLS**, which focuses the relevant control.
- Environment tag is required and drives safety rules.
- Cloud discovery returns and shows at most 20 matching databases. The backend reads bounded cloud pages and stops once it knows there are more matches. The UI says more may be available rather than inventing a remaining count; incomplete searches show the reason. Refining the search reads later cloud pages, and hidden rows cannot be preselected or added. Editing terms clears the old results, and newer searches own their results. CLI `conn discover --save` requires a complete search; refine `--match` or `--region` if it is incomplete.
- **Find Azure SQL databases**: lists databases the Azure CLI login can see (Resource Graph, metadata only), with suggested aliases and environments inferred from names (`prd` → production, `alp`/`stg` → staging). Saved with Entra ID, so nothing secret is stored. Production entries are unticked by default.
- Saved connections also live in the sidebar, so switching is one click from anywhere.
- Any saved connection, imported, discovered or added by hand, can be removed from its card's ⋯ menu after an inline confirmation (Escape cancels). Removing forgets its metadata and this device's scratch editor tabs, and leaves the workspace if it was open. Culprit attempts to delete a saved keychain password. If deletion fails, a dialog identifies the keychain account for manual cleanup even if retiring saved reports also fails. A connection the CLI already removed simply leaves the list.
- Saved reports outlive a removed connection, like `culprit conn rm`, but never another connection that takes its name: adding, importing, discovering or renaming into the name first moves the old reports to `reports/.removed/`, so the card and the first open show only this database's scans. A connection saved without a password never reads one from the keychain, so a password left under a reused name can't reach another server.
- Dismissed findings and editor drafts belong to the saved connection and its database target. Renaming a connection preserves them. Replacing the target, including a different jump host, starts a separate set. The editor restores only drafts assigned to that saved target. Older global dismissals do not hide findings on other databases.
- A saved scan records which saved connection and target produced it. A rename keeps access to those reports.
  If a saved ID is edited to point at a different target, its old reports remain available as local files.
  The new connection cannot publish them to an agent as reports from that target.
- Secrets live in the OS keychain. Connection metadata lives in `~/.config/culprit/connections.toml`, shared with the CLI.
- Culprit keeps keychain account ownership in the private `connections.credentials.json` beside the connection file.
  A separate private `connections.credential-key` authenticates the records. The registry holds account identifiers,
  saved IDs, destination fingerprints and retirement state. It contains no passwords. Keep both files with the
  workspace when backing up credentials. Copying these files to another workspace does not transfer keychain access.
  Changing the engine, host, port, user, authentication kind or SSH route requires entering the password again.
  Renaming a connection or editing display settings keeps its stored password. A missing declaration alongside an
  existing registry requires recovery. Culprit leaves the registered passwords alone. Restore the matching declaration
  with Culprit and its collectors stopped.
- The workspace keeps derived route generations in `connections.generations.json` beside the connection file.
  It holds digests, counters and random issuance identifiers, and no credentials. Deleting it invalidates outstanding
  grants, approvals, queued work and scoped local captures. Every application write issues a fresh generation for that
  row, even when the settings already match. An external rewrite of the same settings keeps its generation.

  A running Culprit process remembers generations it has seen revoked. Replacing files with a backup cannot
  make those generations current again in that process. If you close Culprit and restore both the connection file
  and its matching generation file, the restored connections and their saved associations can be used again.
  Edits made and reverted byte-for-byte before Culprit sees them are invisible. Use Culprit to make changes when
  you need to invalidate existing grants.

  A local capture's authenticated manifest binds its exact observation and outbox to that saved id and generation.
  Culprit checks the manifest against the journal before opening captured evidence for an agent. The workspace files
  and outbox remain inside the local owner's trust boundary. Someone who can rewrite both the journal and the
  captured files consistently can already open those files directly.

### Connected header

One line that answers "what am I looking at, and can I trust it":
`● shop-staging · SQL Server 2022 (Azure SQL Database) · Query Store on, 7 days · read-only · scanned 12 s ago ↻`
Missing capabilities show as a quiet chip ("3 checks locked") that opens Doctor. *Scanned 2 min ago ↻* sits at the
right of the top bar and re-scans on click (⌘R).

**Screenshot** (camera at the right end of the top bar, or *Screenshot this view* in ⌘K): a PNG of the workspace, the top bar and the view, never the sidebar and its connection names. The webview takes it itself, so it is exactly what the window shows (scroll positions, theme, Retina resolution); the button and any toast are hidden for that frame. It goes on the clipboard only (nothing is written to disk) and the toast says *Screenshot copied*. Desktop app on macOS for now; elsewhere the button isn't shown.

### Workload window

Query Store keeps history by time, so Dashboard, Findings, Queries and Schema carry a **Last hour / Last 6 hours / Last 24 hours / Last 7 days / Last 30 days** picker in the top bar (`W` cycles it). The choice is remembered per connection and exact execution group. Each group and window has its own cached report: changing the window shows its saved result while a fresh scan runs. When the store holds less history than asked for, the picker names what the numbers cover ("Last 13 days (all kept)") and marks the longer choices that would show the same data. Cumulative sources (`pg_stat_statements`, the SQL Server plan cache) show "since <reset>" instead of a picker. Shares based on an older subset of scans state its dates; more recent observed calls keep their own period and are not diluted into a lifetime daily rate. CLI: `culprit scan <conn> --window 6h` (days, hours or minutes: `6h`, `90m`, `2d`, `1d12h`, up to 90 days), or `--window-days 1|7|30`; `dashboard` and `waits` take the same flags to read that window's latest scan. Query Store keeps history in intervals (often an hour), so a window starts at the start of the interval its edge falls in, and the workload says how many hours it actually covers.

### Query history groups

When the database reports separate execution groups, **Query history** in the top bar offers its own labels and native group identifiers. A scan through the shared provider path retains a separate analysis for each available group. **Overview** keeps its independent default report; when the source establishes one unambiguous default group, the header also shows that actual group. Multiple groups retain separate query counts, plans, waits and comparisons. Selecting a group opens its exact saved report without another scan when that report is available. Missing or unreadable groups remain explicit.

The selected group and its time window are remembered per connection. Switching either clears the old query, finding and period-comparison selection; late responses and errors belong to their original connection, group, window and language. Changing language rereads saved evidence without starting a scan. Finding exports, agent briefs, verification and captured-plan exports use the displayed report’s exact saved reference. Verification opens the exact resulting report even if another scan became latest meanwhile.

An execution group describes recorded history; the connection keeps its configured route. Retained actual plans require independent execution-group qualification. Where that proof is unavailable, the app shows the refusal and offers the editor as a separate current-route action, without presenting a new measurement as the historical group’s actual run.

### Dashboard

One database at a glance, and where a connection opens. Not a wall of charts: a calm grid of fourteen tiles, each answering one question in a plain sentence first (*"Database time is up 2.3× in the last day compared with the 6 days before."*), then a small honest picture, then one quiet line on what the numbers cover. Clicking a tile (or Enter on it) opens the view that explains it.

- **Headline.** The most urgent tile's sentence, with a dot in its colour, and chips for every tile that needs a look (bad first, then by urgency: right now, database time, findings, query statistics, deadlocks, health, waits, plans, indexes). When nothing does: *"Nothing needs a look right now."* Below it, what the numbers cover (*"Query Store, the last 7 days · scanned 2 min ago"*).
- **Tiles.** *Database time*: per day (or measured totals under 20 hours), runs, CPU share, the step chart with plan flags, brush to compare, **What changed?**, and the queries that switched plans. *Findings*: counts by severity as one bar and the top three. *Top queries*: five rows (verb, table, predicate, trend line, share). *Where time goes*: the wait mix as one bar and a legend. *Right now*: running, blocked and idle-in-transaction sessions, a five-minute activity line, the blocking chain's sentence; read every 5 s, *"Updated 3 s ago"*, paused while the window is hidden. *Health*: every graded signal as a coloured square, the worst named; with none graded, only the measurements. *Deadlocks*: ticks across the period and the patterns; Postgres shows its counter. *Indexes*: to add (with the share of database time behind them) and to clean up (with the space). *Plans*: how many captured plans have something to fix, and the commonest problems. *Query statistics*: what the source covers, or the one statement that turns it on (copy, open in the editor, re-scan).
- **Numbers first.** A tile leads with its numbers or picture; its sentence follows in quieter type, and its last line (where the counters come from) stays to two lines with the rest on hover. The page headline is the most urgent tile's sentence, so that tile doesn't repeat it.
- **Honest everywhere.** Every engine gets every tile. When an engine, login or scan can't show a signal, the tile is *unavailable* and says why in the engine's words (*"PostgreSQL keeps no history of what sessions wait on."*, *"MariaDB isn't counting waits: performance_schema is off"*) with the fix where there is one. Without query statistics, turning them on leads the page and the tiles that need them sink to the end.
- **Beyond time: storage, connections, replication, failing queries.** Four small tiles under the health row. *Storage* leads with the slowest file by what it's waited on for (data reads, log writes; "under 0.01 ms" rather than "0.00"). *Connections* says whether connections are reused or opened per request, and how many of the allowed are in use. *Replication* lists replicas and slots worst first, and says plainly when there's nothing to fall behind. *Failing queries* ranks statements by how often their runs fail or are cancelled; PostgreSQL, which keeps no per-statement error count, says so. Each leads with its check's finding when there is one, so the tile and the finding never disagree.
- **Same words as the CLI.** The tiles come from `culprit_checks::dashboard`, the code behind `culprit dashboard` and the MCP `dashboard` tool; only *Right now* is polled by the app (it words its tile identically).
- **Layout.** Twelve columns from ~880 px of content (a 1180 px window gets the full layout), two below, one on narrow panes; container queries, so it follows the content area. Light and dark, tabular numbers, no chart library, skeleton tiles in the same places while loading, reduced motion respected. The view is code-split; its skeleton is in the main bundle.
- **Keyboard.** `j` or `↓` steps into the grid; arrows move to the nearest tile in that direction, `j`/`k` and Home/End in reading order; Enter opens; `v` opens What changed; `2` is the ranked findings.

Why it leads instead of the findings list: the list answers "what should I fix", the dashboard answers "is anything wrong right now, and where should I look", which is the first question on opening a connection, and the list can't show blocking, deadlocks, a jump in database time or statistics that stopped recording. The findings are still the top of the dashboard's Findings tile and one key away.

### Findings (formerly Overview)

- Headline sentence: *"14 opportunities. The top 3 account for 38 % of database time over the last 7 days."*
- Vital signs strip: database time per day, what the database waits on (CPU / IO / locks / memory / network), size, data window.
- Information and history are folded away by default, with their own count and an explicit label when opened. Historical counters do not mean that a query stopped running.
- Filter chips: All · Indexes · Queries · Maintenance · Config · Health, with counts.
- Ranked list. Each row: impact bar, severity dot, human headline and only what the group, the chips and the bar don't already say: the subject (a table, an index), "Last ran…" for stopped findings, and the impact when there is no share of database time. Information and history rows are one step quieter, never faded like dismissed ones.
- Detail pane on the right; the first finding is selected on open. `j`/`k` move, `Enter` focuses detail. One tag says how much it matters, with what to do and the confidence in quiet text beside it; the summary's first sentence leads and the rest is one **Full explanation** fold away; every metric is reachable (**Show N more**). The finding's ID is in **Share → Copy finding ID**, never on screen.
- Below the vitals, folded under **Database time chart** (remembered), **database time per hour** across the window (a step chart; hover for each bucket's time, runs and range). Query Store's intervals on SQL Server; for sources with running totals only (`pg_stat_statements`, `performance_schema`, the plan cache) the buckets are the gaps between Culprit's own scans, so a trend appears from the second scan on and the chart says "between N scans".
- Findings whose queries stopped running (silent for 20× their usual interval, and for 20 hours or more, before the window ends) sink into a dimmed **Stopped running** group with "Last ran 7 h ago". A multi-day window otherwise keeps ranking yesterday's already-fixed problem first. Quiet for less than that, a finding stays active and says so ("This query hasn't run in the last 1 h 38 min of this scan's data: too short a time to say it stopped"): a request every two hours, or a batch an hour ago, comes back. A finding on statements that stopped is told in the past (its title, and the summary's lead), offers no SQL that creates an index or statistics for them, and names the statement that may have replaced them.
- Findings about statements that ran once in the window (an export, a backfill, a query someone ran by hand) are Low, rank low and say so first: one run shows what it cost, not that it will run again. Every engine and every check that rests on how statements ran; one run is never "stopped running", and the index advisor, the dashboard's plan tiles and foreign-key evidence leave such statements out like stopped ones.
- **Advice has to hold.** A type mismatch is only a column SQL Server implicitly converts to compare it with a value of another type (`converts_column`, shared by the plan parser, insights and checks); a `CONVERT` the query writes itself, or a converted parameter, is not one. Every suggestion of an index for a scan uses one bar (`INDEX_KEEPS_AT_MOST`: the filter keeps at most a tenth of the rows read); past it the scan is the right plan, and the advice is to read fewer rows or columns.

### Where time goes (waits)

The Findings view's middle card always answers "where does the time go", on every engine: the biggest category in plain words, a bar you can click by segment, and a legend. When the scan recorded no waits (PostgreSQL without `track_io_timing`) it says "Not tracked" and offers a live sample instead of disappearing. Under it, one calm health line names the signal that most needs a look, or says all is healthy.

Clicking either opens one panel with three tabs (`1`/`2`/`3`, `←`/`→`, `Esc`):

- **Where time goes:** categories (CPU, disk reads, row access, locks, in-memory contention, log writes, sending results, parallel queries, memory grants, compiling plans, everything else), each with what it means, one sentence about this database ("3 queries return 50K+ rows per call"), and the queries behind it with their share and their wait per run. A row opens the query. Categories an engine can't attribute say so.
- **Right now:** a 10/30/60-second sample. SQL Server and MySQL difference two readings of their wait counters; PostgreSQL samples busy sessions every second. It runs in the background (close the panel; it keeps going) and is compared with the scan's usual mix ("+64 pts vs history").
- **Health:** pressure signals as tiles, each with when it was measured (now, or what a total began with and how long ago that was) and what healthy looks like in words, the oldest open transaction, and on Azure SQL Database the last hour of CPU, data IO, log writes and workers against the tier's limit (gridlines, dashed limit, peak, cursor readout).

Per engine: SQL Server attributes every Query Store wait category to queries; MySQL attributes lock time (table, metadata and InnoDB row locks) and reports the rest server-wide since startup; PostgreSQL keeps no wait history, so history is per-statement disk-read time when it's timed (WAL write and sync time is mostly the WAL writer's and commits', outside statement time, so it isn't counted as a share of it), and "right now" is session sampling. Short windows are never stretched into per-day or per-hour rates.

Health colors are assessments, never thresholds on an isolated ratio or size. CPU use is measured utilization of the selected database's limit, where available; the scheduling share of waits is historical context. Resource samples and dated events follow the selected window. A source that holds only an hour, or only cumulative totals, states that coverage explicitly. Historical counters are grouped separately, and missing measurements are unavailable. Compiles come from this database's Query Store entries: lifetime compilation totals stay separate from selected-window runtime unless the entry began inside the window. Cloud measurements use the same selected period and distinguish observed limits from proven query delays. Query, table, storage, replication and health warning colors follow the report's evidence assessments.

Replica-local observations stay separate from database-wide claims. An index without reads on one server is reported
as Low, says that it is about this server, asks to check the replicas and offers no statement; a statement to disable
or drop it needs the counters of every read-serving member throughout the counter period. Recent index lock/escalation counts require matching native counter ownership and reset evidence,
not server uptime from another connection. Without that proof, retain the observed totals as context and explain
the missing comparison. Tuning facts may use query costs and offer plan-change SQL only within their proven native
population and management route. Current topology and matching query IDs do not supply that proof.

Planner cost constants stay visible as settings; a default alone supplies no measured reason to change one. A saved statistics warning describes the plan's compilation, not current statistics: index seek keys do not prove that each column has a histogram or that a refresh is needed. Frequent empty calls can be polling or request-driven checks, and statement counts do not reveal transaction boundaries. Advice names these possibilities and asks for the evidence needed to choose a change.

Cleanup and row-version retention appear in Health as a short explanation with source qualifications. Native records
start collapsed and page in bounded groups. The detail distinguishes a recorded cleanup mechanism from size,
missing coverage and unresolved ownership. It keeps original session/transaction references and current versus
previous statement context; preparation time stays separate from transaction begin time. Failed acquisition or an
unavailable explanation remains visible instead of falling through to a healthy empty state.

YugabyteDB's **Recorded activity** shows retained ASH task observations, with the source's own dates, node and role
scope. Percentages are shares of sample weight; YSQL and DocDB components can overlap, so they are not elapsed query
time or CPU utilization. Event groups are paginated, query links use matching identities without borrowing runtime
statistics, and partial or unavailable history says why. Live sampling remains a separate measurement.

YugabyteDB's **Recorded terminations** opens dated unexpected backend terminations under Health. These are retained
records, with native login visibility and their own node/window scope, rather than a complete count of failed runs.
The table is paginated; missing query identities remain unresolved. Raw SQL and arbitrary messages are not collected,
and a SIGKILL record alone never becomes a claim that the node ran out of memory.

Native YugabyteDB node resources appear separately under Health: host CPU user/system fractions, host memory and
the TServer's tracked memory with its own soft/hard limits. They cover shared nodes and processes, have their own
observation interval, and never grade the selected database's pressure. Unknown, zero and unlimited remain distinct;
missing nodes and partial reads are explicit, and larger node lists are paginated.

### Finding detail (the heart of the product)

```
INDEXES · high confidence · mssql.missing-index:dbo.Orders(CustomerId)
Orders are looked up by customer without a matching index
What's happening   plain-language paragraph
Impact             share of DB time · executions/day · avg duration · reads/execution
Evidence           affected queries (click → Queries) · plan excerpt with the hot operator highlighted
Fix                script, production-safe variant (ONLINE / CONCURRENTLY), cost of the fix
Verify             how to confirm: re-scan after deploy, what-if plan, run on alpha
[Copy fix c] [Copy for agent a] [Open in editor e] [Dismiss d]
```

**Copy for agent** produces a self-contained markdown brief (problem, evidence, fix, verification) to paste into a coding agent, which then writes the migration in the codebase.

Numeric metrics remain compact tiles. Text evidence, such as statistics names or an error message, uses a full-width row with its label above readable, selectable text that wraps without clipping. The app and HTML exports use the metric's unit to choose the layout.

**Check coverage** distinguishes a measured negative result from missing or partial evidence. A check with no finding
is never labeled healthy merely because it returned nothing. Reasons remain available beside the assessed count,
with inapplicable checks and provider limitations folded separately. Health also shows current allocation and
operational evidence, labeled with database/server scope and each counter's own dates. See
[provider coverage](providers/coverage.md) for the measurements and their limits.

### Queries

- Dense table: share of DB time (bar), total time, executions, average, max, rows/exec, reads/exec, CPU, plan count. Sort by any column, `/` to filter.
- A **Trend** sparkline per query: average duration per run across the window, red when the `regression` check flagged it.
- Query detail: numbers, an **Over time** chart (average per run as a line, runs as bars, dashed markers where a new plan first ran), linked findings, formatted SQL and the plan.
- SQL Server: plan history from Query Store (several plans for one query is the regression story). Postgres: generic plan via `EXPLAIN (GENERIC_PLAN)` on 16+.

### What changed and runtime spread

"It was fast yesterday" is the most common performance question, so comparing two periods is one gesture, not a report to configure.

- **Charts with context.** Every time chart (Overview's database time, a query's Over time) has value gridlines, local-time ticks, a peak marker, a readout that follows the pointer or the arrow keys, and flags where a plan first ran. A partial first bucket (data starting mid-bucket) is hatched and drawn dashed instead of reading as a cliff. Rates are per hour, or per minute when buckets are shorter than an hour.
- **Compare by brushing.** Drag across the Overview chart (or Shift+arrows, then Enter) to compare that range with the same length of time before it. `V`, the **What changed?** button, presets (last hour, 6 h, 24 h), a **Since** time (a deploy) or a plan flag's click all open the same panel in the detail pane.
- **The answer is a list of sentences, not a grid.** Groups: Got slower, New, Got faster, Stopped running, then Not comparable and Too few runs, with About the same folded away. Each row: verb · table · key predicate, a sentence ("Got 4.1× slower at Tue 14:05, when SQL Server switched from plan 815 to plan 685"), a before → after dumbbell on one log scale for every row, and a plan chip. Opening a row shows runs, average, fastest, slowest and database time per period, what differs between the plans, the SQL, and links to Queries and the editor.
- **Rigor that doesn't need explaining.** Averages are weighted by runs; a query needs 10 runs in each period and a 1.5× change (and at least 1 ms per run) to count. A missing period is never zero: a query Culprit's earlier scans didn't track is *Not comparable*, with the reason. A query is called stopped only when the source recorded at least half of the recent period, and a source that can't tell never says so. Periods snap to Query Store intervals or to the nearest scans, and the panel shows the snapped periods and how much of the baseline the source covers. Short periods report the totals measured, never a per-hour extrapolation.
- **Every engine answers.** SQL Server compares Query Store intervals and names both plans, with what differs between them (Key Lookup → Clustered Index Scan). Postgres and MySQL compare Culprit's own scans (at least three) and notice a plan change from the plan shapes those scans captured.
- **Runtime spread** (Queries → Summary): statement and plan statistics have their own lanes on a shared log scale, with native extrema, average and standard deviation where available. Each independently read distribution has a separate lane, source and population. Captured-sample quantiles are recorded values; native histogram quantiles are bounds, with exact native timer units and counts retained. A later histogram never borrows an earlier summary's count, extrema or reset, and is never clamped to its maximum. Compiled parameter context belongs to the exact native plan; parameter-sensitive child plans retain their parent/dispatcher relationship without adding dispatcher executions.
- **Runtime variation** (`parameter-sensitive`): materially different recorded plan averages or a qualified population's pronounced runtime tail support an informational investigation candidate with low causal confidence. Neither observation establishes that parameter values selected the plan, that plan lifetimes overlapped, or that the faster population's plan is safe for other inputs. Investigate input size/skew, estimates, compilation context, waits and competing resource demand. Keep native tuning recommendations independent; do not manufacture savings or a force/recompile/optimizer-policy ladder from variance alone. `unstable-query` follows the same evidence limits.
- **Honest numbers everywhere.** Under 20 hours of history, Queries, Overview and finding cards show runs *in the measured span*, not per day.
- **What changed around it.** Every time chart has a change lane under it: marks (a deploy, a migration: `culprit mark`, the app's **Mark** button, the `mark` MCP tool), tables, columns, indexes, procedures and views, settings, upgrades, restarts and cloud throttling (shaded on the plot). Times are exact where the database dates the change (SQL Server `sys.objects`, MySQL `CREATE_TIME`/`LAST_ALTERED`/`variables_info`, Postgres configuration reloads and, with `track_commit_timestamp`, index builds) and otherwise a bracket between the two scans that noticed it. MySQL moves the date of a setting also when a session sets only its own value, so such a date counts only with the statement that set the value for the whole server. A `SET GLOBAL` inside a function, a trigger or an event leaves no trace in MySQL's statistics: two scans still show the new value, without a time or a reason. A changed setting says whether the server dates it, or why not; each scan compares itself with the previous one and keeps the result next to its report. A list that one of the two scans didn't read in full, such as the indexes, is named as not compared, and nothing in it counts as dropped. Hovering or focusing a marker shows all its changes in a list that fits the window. The wheel and keyboard scroll long lists. Clicking a marker compares since then. In What changed, a strip shows both periods with their changes, **Around then** lists them oldest first with how many queries each may explain, and each row carries its likeliest explanation ("Index ix_orders_status was dropped from public.orders"), ranked by how directly it touches the query (its table, its procedure) and how close it is to the moment the query changed; statistics updates only appear when they precede a plan change, throttling only explains slower runs with the same plan.
- **Cloud limits.** For Amazon RDS/Aurora and Azure SQL Database or Azure Database for PostgreSQL/MySQL, Health shows what the cloud measured (CloudWatch through `aws`, Azure Monitor through `az`, read-only, the person's own sign-in): CPU against a burstable class's baseline, CPU credits, IOPS against the provisioned limit, storage and EBS burst balances, disk latency, DB load against vCPUs, the tier's CPU/data IO/log write/worker percentages, each against its limit with episodes shaded and listed ("CPU credits ran out … held to its 20% CPU baseline"). The notes name each metric that came without data, that the cloud calls incomplete, that a smaller second request left out or whose limit isn't known, and the summary then says that it covers only a part. Fetches are cached a few minutes per resolution; the CLI is `culprit cloud`, agents use `cloud_metrics`.
- The Queries table's Query column reads verb · table · key predicate; Max, Rows/run and Reads/run step aside on narrow panes (then the Trend column), so the table never scrolls sideways.

### Plan viewer

- Accepted formats and product labels come from the core product catalog. Every product has a captured comparison sample, available in desktop builds and the browser demo. Samples load only when requested. Catalog and parser tests require coverage for new products.
- **Open events XML** is available before and after loading a plan. A selected local SQL Server event export opens in its own dialog, with folded attention/error records and deadlock graphs. Original clock limits and incomplete input stay visible. The artifact is independent of the selected database and its health; closing, replacing, leaving or changing language retires its owned read.

An indented tree, read top-down like a profiler call tree, instead of a box-and-arrow graph. It scales to large plans and is scannable.

- Each row: operator, object, estimated → actual rows with a misestimate badge (`×4,100 under`), self cost bar coloured by heat.
- The hot path is expanded and marked; cold subtrees are collapsed.
- Warnings are chips on the row: implicit conversion, spill, key lookup, no join predicate, missing index.
- Selecting a node shows all its properties. A raw view shows the original XML / JSON.

### Plan insights

Every plan Culprit shows (Query Store, plan cache, Explain, Analyze, imported files) runs through one rules engine, `culprit_core::insights`: a pure function of the plan, so the diagram, the Operations table, findings, the CLI and the MCP server all say the same thing.

For a query in a saved scan, recommendations also use that scan's workload window and catalog. Historical or cheap statements retain their structural observations with low current urgency; a small table's full scan is accompanied by growth guidance rather than a claim that it will scale safely. Current index coverage and payload width can change the advice. Standalone imported plans retain structural analysis without claiming measured database-wide urgency.

- **What an insight is.** One plain sentence ("Looks up 20K rows in shop.orders one at a time"), the operators it is about, the share of the plan's work at those operators (the ranking key after severity), why it matters with the plan's own numbers, a fix (SQL to copy where there is a statement; Culprit never runs it) and a way to verify the fix worked.
- **32 rules across the three engines.** SQL Server: key/RID lookups, implicit conversions, the optimizer's index hints, eager index spools, scalar UDFs, table variables, blocked parallelism, thread skew, spills, unused or waited-for memory grants, many-to-many merges, remote queries, missing statistics, optimizer timeouts, the legacy estimator, slow compiles. Postgres: heap fetches on index-only scans, lossy bitmaps, workers that didn't start, JIT overhead, per-row SubPlans, spills (sort, hash batches, hash aggregate). MySQL: join buffers, temporary-table grouping with filesort, dependent subqueries, ignored indexes. All engines: scans that throw most rows away, functions or casts around filtered columns, leading-wildcard LIKE, NOT IN, misestimates, repeated nested loops, big sorts, cross joins.
- **Honest coverage.** When a plan can't show something (an estimated plan has no actual rows; MySQL records no memory grants), the rules that need it stay silent and one sentence under the list says so, so "no problems found" is never a false clean bill.
- **Relational inputs.** Distinguish TVPs, local table variables, temporary tables and table-valued functions using qualified native declarations and plan scope. A name starting with `@` is unresolved evidence by itself. Reused cache handles and historical plans cannot borrow a different module version's declarations or parameters.
- **Input estimates.** Distinguish accessed-row volume from the fraction kept by a filter. A complete, qualified serial TVP scan can establish consumed input; partial, repeated and parallel access cannot. Neither input volume nor different parameter representations alone establishes harmful cached-plan reuse. Missing actuals stay unknown, and TVP/local-input advice never generates persistent-table index or statistics SQL.
- **TVPs and memory grants.** Link a measured oversized grant to a completely observed TVP overestimate on the same memory-consuming branch. Present that relationship as an investigation, with compilation and temporary-table tradeoffs and a comparable-input verification; it does not prove how the grant was sized or authorize a memory-setting change.
- **Estimated memory.** Desired memory in an estimated plan stays informational, even for a busy query. It does not establish an actual reservation, grant wait or pressure on other queries.
- **Temporary work.** Native spill measurements establish recorded work, without establishing its elapsed cost or cause. The plan viewer and finding share the same qualified advice: compare actual input and estimates, applicable memory limits and concurrent demand; order-based remedies require a sort. Verify elapsed time, CPU and resource pressure under comparable load, rather than treating zero spills as the sole success criterion. A spill does not hide an independently heavy query.
- **No echoes.** One cause is reported once: a key lookup owns its covering-index fix (the optimizer's hint for the same index is dropped), NOT IN owns its spool and repeated loop, a function on a column owns the scan it causes, a cross join isn't also a loop problem.
- **Where it shows.** An Insights list above every plan (severity, area icon, impact bar; expanding one shows why, the fix with Copy, the verify step, and selects the operator); a numbered severity badge on the operator's card in the diagram and its row in the tree; an Operations view (sortable table of every operator: self and inclusive share, estimated vs actual rows with an "off by" ratio, runs, rows read, time, issues; filter and keyboard navigation); and the operator panel lists the insights about the selected operator.
- **Findings.** The `plan-insights` check turns medium and high insights on queries with at least 1% of database time into findings (one per problem and table, merged across queries; severity capped by the query's share), leaving to other checks what they already report (implicit conversions, spills, cross joins, missing statistics, filtered scans, missing indexes). A function or leading wildcard on the scanned column replaces filtered-scan's index advice for that query, since that index wouldn't be used until the query changes.

**Diagram.** Operator icons (seek, scan, lookup, loop/hash/merge join, sort, aggregate, spool, parallelism, compute, filter, limit), compact cards with the operator's share as a bar along the bottom edge, auto-fit and centered on load with a Fit button, pass-through wrappers (MySQL's query block, a 0% Compute Scalar) folded into the edge label, row counts in pills beside the edges and arrowheads for data flow. **Operator panel:** what it does (seek and filter conditions), rows (estimated, actual with a ratio badge, runs, read, thrown away by the filter), cost (self and inclusive share, optimizer units, CPU/IO split), warnings, then every raw property collapsed and searchable with readable numbers.

**Query detail** has Summary, Plan and History tabs (P toggles the plan; the last tab is remembered). Summary shows the top plan insight as a teaser that opens the plan.

### Plan compare and sharing

Two plans of the same statement (two Query Store plans, before and after an index, staging and production) side by side, explained rather than drawn:

- **Verdict first.** A pill ("151× costlier", "2.0× faster", by actual time when both plans ran, else estimated cost) and one sentence that says why: "Plan 69 is estimated 151× more expensive because it scans customers (88% of its cost) where Plan 68 seeks ix_customers_email."
- **What changed**: access, operator, added/removed branches, cost shifts, row changes, warnings; J/K step through them and select the step in both diagrams, centred like SSMS's compare.
- **Why**: the conditions the optimizer saw that differ, in plain language: estimator version (compatibility level), compiled parameter values, row estimates (with stale statistics from the connection's latest scan), indexes per table, type conversions that stop a seek, parallelism, memory grants and spills. Each engine gets the scenarios its plans carry evidence for.
- **Properties**: the selected step and its match, grouped (what it does, rows, cost, warnings, engine properties), with ≠ on every difference and identical engine properties folded away. Database names are ignored so prod and test plans line up.
- Diagrams tint identical regions alike on both sides; changed steps are dashed amber, steps only one plan has are dashed grey. Zoom and scroll move together unless Sync is off.

**Share** (plans, comparisons, findings): copy Markdown for a pull request, save a self-contained HTML page (inline SVG diagram, light and dark, prints cleanly, no scripts or network), or save the plan's own text (.sqlplan opens in SSMS). "Redact values" is on by default and remembered; exports never include connection names or credentials. **Verify fix** on a finding re-scans and answers in place: fixed, still present (with why, e.g. the window still holds earlier runs), or can't tell, plus any new findings.

### Live

- A thin status strip leads: a live dot with freshness (*"Updated 2 s ago"*, *"Paused while hidden"*; polling stops when the window is hidden or paused), a five-minute sparkline of active and blocked sessions, and a Sessions / Deadlocks switch.
- Active sessions (idle hidden by default), long transactions, idle-in-transaction (amber left stripe). Auto-refresh every 2.5 s, space to pause. If the list of locks cost the server much, Live keeps the last one for a while. It says from when it is, why and when the next one comes, and the button beside that asks at once. If the list didn't come, the same place says why the locks are missing, and Live waits as long as if the server had worked on it all that time. Kill/cancel exists only on non-production connections.

#### Blocking chains

- Blocking is a tree, not a banner. Each chain is a calm card: a severity dot, one sentence (*"Session 57 has been idle in an open transaction for 12 min; 9 sessions wait behind it (an exclusive lock on shop.orders)."*), facts (transaction age, waiters, longest wait, the engine's wait type), what it usually means and what to do (two lines, *More* for the rest), and the tree of who waits behind whom.
- Lock names are words: `LCK_M_U` → "an update lock", MySQL `X,REC_NOT_GAP` → "an exclusive row lock", a Postgres wait on a transaction id → "a row lock". The raw wait type stays visible as a small code chip.
- Head kinds: idle in an open transaction (the classic: missing COMMIT, an error path, slow work inside the transaction), running while holding locks, idle but holding locks, not visible to this login. The advice is engine-specific (`SET XACT_ABORT ON`, `idle_in_transaction_session_timeout`, `innodb_lock_wait_timeout`).
- The head row offers *End session* (and *Cancel its statement* where the engine can) with an inline confirm, on non-production only. Rows are focusable; arrow keys move, Enter (or a click) highlights the session in the table.
- Lock details are read only when someone waits (one extra query): SQL Server `dm_tran_locks` + partitions; Postgres `pg_locks` (row waits resolve to the table through the waiter's tuple lock); MySQL `performance_schema.data_lock_waits` + `data_locks`, and whose a lock is from its transaction in `INNODB_TRX`. MySQL idle heads show their last statement from `events_statements_current`.

- If sessions wait for something of which there isn't enough for everybody, such as memory to run queries, the server names nobody whom they wait for, so there is no chain. A card of its own above the chains then says how many wait for what, and names who has it by the rules of an incident. Its details show each of these sessions with its client and its statement. If this read doesn't show who has it, the card names the read of the collector that does.

#### Deadlocks

- Sources: SQL Server and Managed Instance read the event files of system_health, which get a deadlock up to two minutes after it happened; MySQL reads the LATEST DETECTED DEADLOCK section of `SHOW ENGINE INNODB STATUS` (keeps only table, index and lock mode; the row contents InnoDB prints are dropped); Postgres only counts them (`pg_stat_database.deadlocks`), so the view shows the counter and asks for the log lines. Azure SQL Database reads only an explicitly configured, bounded database-scoped `culprit_deadlocks` event session. Collection never creates or starts tracing. Missing configuration and truncated buffers remain unavailable, with the setup guide linked from the provider documentation. The in-memory target keeps recent events only and is cleared on restart; its native generation and event sequence show whether it was restarted, not that everything is still there.
- Paste (⌘V) or drop any of the three formats (SQL Server .xdl XML with DTDs refused, InnoDB status, Postgres `deadlock detected` log lines) to have it explained.
- Each deadlock gets a pattern (key lookup, read-then-update, opposite order, lock escalation, parallelism, lock cycle), a headline that names the tables and the victim, an exact story (*"Session 75 held shop.customers and wanted shop.orders; session 73 held shop.orders and wanted shop.customers."*), numbered fixes with copy-only SQL and links to the same fix as an existing finding (e.g. RCSI), and both statements.
- The graph: processes on the sides, locks in the middle; solid lines hold, dashed arrows want; the rolled-back process is tinted. Hover or focus a box to follow its locks.
- Every scan records a day of deadlocks; the `deadlocks` check groups them by pattern and tables: *"Two queries deadlocked 6 times in the last day (key-lookup deadlock on shop.customers)"*, leading with the primary fix and offering RCSI as the alternative.
- In an archive, each deadlock is an incident of its own. If the same one, by pattern and tables, happens for the third
  time in 24 hours, one finding says so with the real number and links the incidents. From the second time on, each
  incident says how often it was until then. A deadlock that no incident tells is a finding the first time.

### Actual runs and live progress

YugabyteDB Live uses native index-backfill row counts, ANALYZE phases and running COPY row/byte counters. Estimated
table totals, transferred bytes and completed COPY transactions are labelled for what they measure and never shown
as whole-command completion percentages. Saved COPY results cannot appear as progress for a later statement.

What a query really did, never by running it behind your back.

- **Last run** (Queries → a query → Plan → *Last run*). SQL Server 2019+ keeps the actual plan of each cached query's latest run when `LAST_QUERY_PLAN_STATS` is on; Culprit reads it from `sys.dm_exec_query_plan_stats` and shows real rows next to the estimates. The time beside it is the start of the last completed run, and the view says that the rows can come from a newer run that hasn't completed. That plan carries row counts only (no per-step time), and the view says so. When the setting is off, a calm card explains what it unlocks and shows the copy-only `ALTER DATABASE SCOPED CONFIGURATION` (also a `last-actual-plans` finding). Postgres and MySQL keep no actual plans; the card says so and offers *Measure it once* when the recorded text is runnable, or *Open in editor* to fill in real values.
- **Measured runs** (Editor *Analyze*, *Measure it once*): SQL Server runs the statement inside a transaction that is always rolled back (`SET STATISTICS XML`), Postgres runs `EXPLAIN (ANALYZE, BUFFERS)` inside a read-only transaction on production and a rolled-back one elsewhere, MySQL runs `EXPLAIN ANALYZE` on reads only. On production only statements the classifier proves read are measured.
- **Every actual plan reads by time, not cost.** When operators carry timing, shares, heat and "Where the 54 ms went" use each operator's *own* time (its inputs taken out: row-mode and Postgres/MySQL times include inputs, SQL Server batch mode doesn't, untimed operators such as Compute Scalar count as their inputs). The receipt above the diagram gives elapsed, CPU, reads (from disk), rows, memory used vs granted, and clickable callouts: the step that took the most time, where a row estimate first goes wrong ("Expected 288 rows, got 270K at Index Seek on support_tickets"), a worker doing most of the work, and spills.
- **Live progress** (Live → click or Enter on a running session). SQL Server: per-operator progress from `sys.dm_exec_query_profiles` and the in-flight plan from `sys.dm_exec_query_statistics_xml`, drawn on the plan (progress strip per card, done ticks, dimmed waiting steps, a ring on the step doing the work, "still reading its input" for sorts and hashes), an overall percentage weighted by estimated cost and labelled as such, and SQL Server's own `percent_complete` for the commands that report it. Lightweight profiling leaves the open/close timestamps at zero, so state comes from rows, finished scans and re-executions. Postgres: elapsed time, waits in words, the estimated plan of the running text, and `pg_stat_progress_*` for CREATE INDEX, VACUUM, ANALYZE, CLUSTER and COPY. MySQL: elapsed time and the plan MySQL is actually executing (`EXPLAIN FOR CONNECTION`), plus stage progress when performance_schema stage events are on. The panel refreshes every second only while it is visible, shows its freshness ("Live · just now"), pauses with one click, and closes with Esc.

### Schema

A health view, not a browser: tables by size with health badges (no clustered index, stale statistics, dead rows), indexes with reads vs writes, size, last use, unused / duplicate flags.

The table detail's Columns and Indexes grids keep stable column widths and one scroll area inside the tab, with sticky headers. Long identifiers truncate with their full value on hover; badges and counts stay on one line. A narrow pane scrolls the grid horizontally rather than squeezing text into vertical columns. Expanding an index keeps the columns in place and shows a bounded list of captured queries, each with its SQL, operations and a link to Queries. The header stays bounded in short windows, with expanded findings reachable by scrolling. Relations keep their source, target and constraint metadata aligned. Data previews scroll inside their result grid.

The **Data** tab reads up to 1,000 rows only when requested, showing at most 100 per grid page. Its quick filter
accepts a WHERE expression; Enter or
**Apply filter** sends it through the backend's read-only policy. Column headers cycle server ordering through
ascending, descending and unsorted. Sorting uses the applied filter, while unsubmitted edits remain marked as a
draft. A failed read keeps the last successful preview visible. Only one read runs at a time; leaving the table or
connection cancels the in-flight preview and retires its response. **Open in editor** carries the current expression and ordering into a query tab.
The workspace also permits only one table preview across views and windows. Built-in providers give preview queries
a five-second execution budget, enforce server limits where available and cancel SQL Server requests explicitly.
The row limit bounds returned data; an unindexed filter or sort may still require a scan, so it is also time bounded.

SQLite virtual tables stay visible and are labelled as virtual; their module-owned shadow tables are left out of table tuning and editor completion. Unknown virtual-table rows and sizes stay unknown. DDL preserves the original module and options, and the Indexes tab explains that the module manages its indexes. An empty index list alone never establishes that every lookup scans the table.

**Compare with…** shows environment drift against another connection of the same engine, from both latest scans: indexes missing on one side (with the `CREATE INDEX` to add it, labelled with the connection it is for; *Open in editor* only when that is the current connection), the same index under different names, tables and columns present on one side or typed differently, and settings and versions that differ. Indexes match by table, key columns, included columns, uniqueness and filter, never by name. The summary names each list that one of the scans didn't read in full.

**Index advisor** (pinned at the top of the table list, `a`): one ranked plan for the whole database instead of per-table notes. Three tiles summarize it (to add, with the share of database time behind them; to clean up, with the space it frees; tables to look at), each a filter. A tile whose list the scan couldn't judge says why (no query history, no plans, no usage counters or less than a week of them), and the check mark appears only when all three were judged.

- **Add** — ordered by the database time of the queries that need each index, never by the optimizer's own impact guess. Candidates come from SQL Server's missing-index requests (merged when one index serves several, linked to the asking queries by query_hash on 2019+), from captured plans that read a whole table and filter on columns no index leads with (every engine), from the indexes an engine builds for itself on every run because none fits (SQLite's automatic index: its own verdict, like the optimizer's requests, never suggested when an index already leads with those keys, and merged with a foreign key's candidate when they're the same index), and from foreign keys with no index. A plan's filter suggests an index only when it keeps a tenth of the rows read or fewer, and only for conditions every row must meet that a default index can seek (not one branch of an OR, not-equal, NOT, or a LIKE that starts with a wildcard); a request merges into another only when that index leads with its columns. The advisor lists what the refined findings say, so a scan a rewrite fixes gets no index. Widening an existing index keeps its uniqueness, filter, key order and included columns, never rebuilds a primary key or clustered index, and brings a disabled one back instead of creating its twin. A request SQL Server last made before the window, 20 hours or more before the scan's data ends, is history; one made more recently says that none of the window's statements asked for it, and stays. Each opens to the reason in one sentence, the queries behind it (click to open them), the optimizer requests it merges, copy-only DDL (or the existing index to widen), the table's writes per day, and how to verify.
- **Clean up** — duplicates, indexes covered by a wider one, overlapping indexes that are barely read next to one with the same leading column, and indexes nothing reads, once the usage counters have counted a week (until then a calm note says why the list is empty). A clustered index (InnoDB's PRIMARY too) is never the one kept in place of a narrower secondary. When the reads of every server were counted, a covered or duplicate index whose keeper isn't read either is shown as unused, never as "keep the other one". Otherwise the keeper is never shown as unused, because another server may read the one that goes. The keys of both indexes are shown side by side with the shared prefix tinted. Counted on one server only, an unread or overlapping index says so, asks to check the replicas and has no statement. Fixes are reversible first: disable (SQL Server), invisible (MySQL); Postgres drops concurrently and keeps the definition in the finding.
- **Tables** — tables read in full over and over (Postgres seq_scan, MySQL rows read without an index), heaps whose reads follow forwarding pointers (SQL Server), and write-heavy tables carrying many indexes.

Keyboard: `j`/`k` move, `↵` opens, `c` copies the SQL, `o` opens the finding, `t` opens the table, `Esc` returns to the tables. Usage counters are stated with their window ("in the 6 days since the server last restarted"), or labelled unavailable without a guessed period. Duplicate and prefix coverage can still be established from definitions when usage and the runtime impact of overlaps are unknown. What an engine can't tell the advisor is said in a calm note (Postgres and MySQL record no missing-index requests; SQLite records none either, and without a query log its candidates are foreign keys only).

### Editor

CodeMirror (loaded lazily). Run (⌘↵, reads in a read-only transaction; on production, anything else needs confirmation), Explain (⌘E, estimated plan, safe everywhere), Explain Analyze (⌘⇧E, executes the query, which can load the server; on production only one that provably just reads). Pin a plan and run again to compare.

Each tab does one thing at a time: while it runs, plans or waits for a production yes, another Run or Explain there is
refused with a note, and only that operation's result fills the tab. Other tabs run independently. Closing a tab (or
leaving the connection) ends its operation: no result lands, a batch sends no further statement, and its question is
withdrawn. A statement the database is already running can't be called back; the editor says it finishes there.

Open SQL tabs, their order, saved-query links and the selected tab are remembered per connection on this device.
Switching connections restores that connection's own workspace; renaming a connection carries it along. Only SQL
and tab metadata are retained, never results or execution consent. Restoring tabs does not run them. Typing saves
only the changed tab's SQL; storage failures remain visible with a way to save a named query.

Result grids show a bounded page, with row numbers and arrow-key cell navigation. Double-click, Enter or **Inspect**
opens a right-side value inspector, with Value / Row views, column selection, previous/next row navigation and copy.
JSON can switch between formatted and raw text without changing number literals or escapes. Plain text wraps;
large values start with a bounded preview and expand on request, while copy retains the full value. The inspector
keeps focus until Escape or Close returns it to the grid, and a new query result retires the old selection.

**Export** saves every loaded row, across all grid pages, as CSV or JSON. The menu states the loaded row count and
whether the result is partial. CSV uses UTF-8, quoted text and a tab prefix for formula-like text, including column
headers. JSON keeps column names and row arrays separately so duplicate names and native value types survive,
and includes the result's truncation flag. Desktop exports go to Downloads without replacing existing files;
the browser downloads the same contents. Query values are exported as loaded, without the redaction used for
shared analysis reports.

### Command palette (⌘K)

Fuzzy search over views, findings, queries, tables, connections, archives and actions (re-scan, switch connection, toggle theme, copy fix, check for updates, turn the daily update check on or off). With nothing typed it lists Go to, then findings, then actions; languages appear only in search results. Queries are listed by what they do, not their IDs.

### Updates

The desktop app checks the latest published release once a day, in the background and well after start-up, so a check never slows opening it. An update is offered quietly at the foot of the sidebar ("Update to 0.2.1"), never in a dialog: one click downloads it with its progress shown there, verifies its signature against the public key built into the app, and installs it; the app keeps running the old version until the person clicks "Restart to update". The signature is bound to the release's version (`requireSignedVersion`), so a tampered manifest can't pass an older package off as newer, and each kind of install (macOS app, Windows installer, AppImage, .deb) only updates from its own kind of package. A check that finds nothing counts for the day; one that finds an update, or can't reach GitHub, is asked again, so an update offered yesterday is still offered after a restart. The command palette checks on demand and turns the daily check off. The CLI never checks on its own (see `culprit update`).

**What survives an upgrade.** Connections, saved passwords, saved queries, editor tabs and preferences carry over (a
preference an older build stored in another form falls back to its default).
Scans, reports and plans are read only in the format the running version saves (`SNAPSHOT_FORMAT`): ones an earlier
version saved in another format are passed over as if absent, never misread. So after an upgrade that changes the
format, history starts again with the first scan: trends, What changed, digests and baselines build from there, and
opening a connection scans instead of showing an older report. A saved plan is read as it was saved: a later fix to an
engine's plan parser reaches a plan when it is explained or scanned again, not one already saved, so a saved reading
stays the evidence it was. Release notes say when the format changes.

### SQL Server tuning, statement families and health

- **tuning-advice** (SQL Server): automatic tuning's plan-forcing recommendations still waiting (Active or Pending; a Verifying or Success one was applied and shows among the forced plans) ("SQL Server suggests forcing plan 815 for a read from orders (estimated 73% less CPU per run)"; a `regression` or `plan-regression` finding for the same query becomes its timeline evidence; a runtime-variation candidate does not replace the native recommendation) with the exact `sp_query_store_force_plan` to copy; forced plans that stopped applying (with the reason, e.g. NO_INDEX); forced plans that apply but scan a table an index leads with, the way the scan filters it, when the scan keeps under a tenth of the rows (a hundredth when the index doesn't hold the columns it returns; Medium, with the `sp_query_store_unforce_plan` to copy, and "forced before the index existed" only when the index is dated as newer); the other forced plans in one Low finding (by hand or by automatic tuning, since when, not run since); Azure SQL Database's CreateIndex and DropIndex recommendations, unless the missing-index finding for the same keys (which then says Azure recommends it too) or the unused- and duplicate-index findings already have them; one an existing index already covers (its keys and included columns) is skipped, since it predates that index and expires on its own, and one whose keys an index leads with but lacks its included columns says widening that index does the same; Query Store hints that fail; and automatic plan correction that is off while fixes wait, or set but not running.
- **query-family**: the same statement sent with different literals — Query Store queries sharing a query_hash (plan cache when Query Store is off), and pg_stat_statements entries that differ only in IN-list or VALUES length — plus plan caches filled with single-use plans. MySQL digests already merge literals; its counterpart is the digest table running out of room (config).
- **One statement under several IDs**: Query Store gives a statement another ID for each procedure, batch, set of connection settings and user. In a recorded hour, IDs whose text and hash both match are one statement. `heavy-query`, `lock-time` and `work-share` judge the sum of all its IDs, list every ID with its own numbers and say what tells the IDs apart. The same hash without a text is only a hint: those IDs stay apart, and `work-share` says that their texts aren't known. A statement gets one of the three findings, the most severe one, and that one also says what else the statement did most of.
- **config** health per engine: Query Store near full / capture mode ALL / waits not captured, legacy cardinality estimation, unlimited MAXDOP (SQL Server); autovacuum off or too lazy for big tables, pg_stat_statements not tracking or evicting, shared_buffers at the 128 MB default (Postgres); performance_schema off, the digest consumer disabled, digests lost, statement text cut at 1,024 characters (MySQL).

### Signals beyond run time

Time and reads say where the work is; these say what else a statement, file or table costs. Each comes from a view the engine already keeps (statistics only, one cheap query each, a failure becomes a collector note), becomes a pure check with a stable id, and shows where the evidence lives: the query detail's **Beyond run time** block (one sentence first, then a row per signal with a dot), **Health → Storage / Replication**, the table header's facts in Schema, and an evidence table on server and index findings. Where an engine doesn't keep a number, the UI says so in one line instead of showing zero.

| Signal (check) | SQL Server | PostgreSQL | MySQL / MariaDB |
|---|---|---|---|
| Runs that fail or time out (`failing-query`) | Query Store aborted and exception runs, with the cancelled runs' average (30 s ≈ a client timeout) | not kept per statement | `SUM_ERRORS`, plus the error code recent failed runs raised (`1205 lock wait timeout`; never the message, which can hold row values) |
| Planning cost (`planning-time`) | Query Store compile time and count | `total_plan_time` with `pg_stat_statements.track_planning` | not kept |
| JIT overhead (`jit-overhead`) | — | `jit_*` columns, 15+ | — |
| Log volume per statement (`log-volume`) | `avg_log_bytes_used`, 2017+ | `wal_bytes` and full-page images, 13+ | not kept (no redo per digest) |
| Lock time per statement (`lock-time`) | Query Store lock waits | not kept; Live shows blocking | `SUM_LOCK_TIME` (row locks from MySQL 8.0.28) |
| Most of one kind of work (`work-share`) | a statement with at least half of an hour's recorded run time, CPU time, page reads or waits of one kind in Query Store, however little time that is | — | the same from the digests of an hour |
| Statements that wait for each other (`contention-share`) | Query Store waits for locks and latches over the last 24 hours, from the collector's saved hours | — | the lock time of the digests over the same hours |
| Many sessions that wait for the same thing (`repeated-wait`) | pages in memory from the activity polls, over the collector's saved hours of a day | — | — |
| Work that grows from week to week (`growing-work`) | run time and runs of each statement in Query Store, from the collector's saved hours and days | — | the same from the digests |
| Statements that were active much longer than before (`sampled-share`) | — | — (YugabyteDB: the samples of its active sessions, over the collector's saved hours) | — |
| Result size (`big-result`) | rows per run ≈ bytes from the plan's AvgRowSize | rows per run ≈ bytes from the plan width | rows sent per run |
| Storage latency (`slow-storage`) | `dm_io_virtual_file_stats` per file, this database and tempdb | `pg_stat_io` by object (16+), `pg_stat_database` read time before; needs `track_io_timing` | `file_summary_by_instance` per file (performance_schema). ClickHouse: the reads of its local disks in the last hour, from `system.metric_log`. The finding names up to three statements that read the most from storage, or wrote the most to the log, since the files were counted: SQL Server and PostgreSQL measure that for each statement, and elsewhere the finding says which source doesn't. They are contributors, and whether one of them is the reason stays open. The collector reads SQL Server's files without the statements, so it takes them from the newest query history that ended before that reading, and opens one only after it has found slow storage. PostgreSQL's files belong to the whole server and its saved statements to one database, so there the collector's finding says that nobody is named |
| Connection churn (`connection-churn`) | Logins/sec and pooled reuse (Connection Reset) | sessions, length and abandoned, 14+ | Connections, threads created, aborted connects |
| Hot rows (`hot-rows`, `last-page-insert`) | `dm_db_index_operational_stats` lock and latch waits per index; sequential keys and OPTIMIZE_FOR_SEQUENTIAL_KEY | — | per statement via lock time |
| Lock escalations (`lock-escalations`) | `dm_db_index_operational_stats` escalations per table (attempts are collected but not reported: the counter moves with SQL Server's background work), with the writes to it that change the most rows per run. The count runs since SQL Server started with no time for each, so a scan compares it with the scan before (a digest with the digest before): High when it grew, Low history when it didn't; without an earlier scan, graded on its rate since the start over an hour or more of counting (once a day High, once a week Medium, else Low: they may all be old). The fix adds an Extended Events session (`culprit_lock_escalation`) that keeps the next escalation with its statement | never escalates | never escalates |
| Untrusted constraints (`untrusted-constraint`) | WITH NOCHECK or disabled FKs and checks | CHECK constraints added NOT VALID | not used by the optimizer |
| Missing histograms (`missing-histogram`) | — | — | heavy filters on columns with no leading index and no histogram (COLUMN_STATISTICS, `mysql.column_stats`), noting EXPLAIN's 10% / 33% guesses |
| HOT updates and bloat (`hot-updates`, `table-bloat`) | — | `n_tup_hot_upd`, `n_tup_newpage_upd` (16+), fillfactor; bloat estimated from pg_stats | — |
| Large rows (`large-rows`) | in-row, LOB and row-overflow pages of each table's heap or clustered index (`dm_db_partition_stats`, or `sys.allocation_units` without VIEW DATABASE STATE): a table of 256 MB or more whose rows average 16 KB or more, mostly in LOB pages. Raised by statements reading or writing whole rows (50+ pages a run and 16+ a row, 1K+ runs a day), by growth since the previous scan (100 MB and a tenth of the table a day) and by 10 GB or more. Names the columns that can hold large values, from the catalog; never samples data | main fork and TOAST table sizes | not split |
| Replica lag (`replica-lag`) | availability group redo and send queues, geo-replication lag | `pg_stat_replication`, standby replay lag, inactive slots keeping WAL | `SHOW REPLICA STATUS` (needs REPLICATION CLIENT) |

Wording follows the rest of the product: "A read from orders times out on every run, at about 15 s", "Planning takes almost all of the time of a read from orders", "Page-latch waits on pk_hot", "Reads from tempdb average 45 ms: storage is slow". Fixes are copy-only (an Extended Events session to capture errors, `OPTIMIZE_FOR_SEQUENTIAL_KEY`, `VALIDATE CONSTRAINT`, `UPDATE HISTOGRAM`, a fillfactor, `jit_above_cost`). A histogram finding whose columns an index finding already covers is dropped; lock time on statements that already fail with lock wait timeouts is left to `failing-query`.

Counts kept since the server started (lock and latch waits per index, escalations, HOT updates, MySQL errors per digest) keep no time for each event: they escalate only on a rate measured over an hour or more of counting (or growth since an earlier scan, or for MySQL a failed run in its recent statement history), and are Low history otherwise. A counter whose start is unknown (PostgreSQL 15+ `stats_reset` before the first reset, pg_stat_statements before 14) makes no rate at all; for pg_stat_statements, a later scan of the same database narrows it: totals that started over since the scan before began after it (the window is at most the time since), and totals that kept counting keep the start the scan before had. One cause is one finding (refine rules): dead rows the bloat estimate counts as empty space stay `dead-rows` with VACUUM; an UPDATE's WAL joins `hot-updates` when its non-HOT rewrites explain it; writes of large values join `large-rows`; statements waiting on a table's locks join that table's `hot-rows` (one per table). Replica lag leaves out configured apply delays, quiet primaries, log-shipping standbys, Group Replication's channels and Aurora readers; logical slots and walsenders are worded as consumers, and `max_slot_wal_keep_size` decides whether a slot can fill the disk.

### MariaDB

MariaDB runs on the MySQL provider and is first-class, not "MySQL with gaps" (the full matrix is in [parity.md](parity.md)):

- **Named as itself.** `VERSION()` decides the flavor once per connector. Badges show "Ma" in MariaDB's copper once a scan has named the server (`ReportSummary.product`); sentences, plan headers, coverage notes and fixes say MariaDB and use its syntax (`ALTER INDEX … IGNORED` from 10.6, `ANALYZE TABLE … PERSISTENT FOR COLUMNS`, `max_statement_time`). The editor uses the MariaSQL dialect.
- **No restart first.** MariaDB ships with performance_schema off. The unlock card leads with one `SET GLOBAL userstat = ON, slow_query_log = ON, log_output = 'FILE,TABLE', long_query_time = 0.1` (only the parts still needed), says connections opened earlier keep the old threshold and that it lasts until a restart unless also written to the configuration, and only then offers performance_schema with a restart.
- **The slow query log table is a real source.** Every logged run is grouped by fingerprint (literals out, lists collapsed), with exact percentiles and a histogram, a timeline from the runs' own timestamps, "What changed" for any period the log covers, lock time as the one wait it records, and the newest real statement of each shape as the sample to plan. It says what it misses: statements faster than `long_query_time`. With performance_schema on, the same log supplies samples for digests MariaDB kept no text for (matched by fingerprint).
- **Plans.** MariaDB's EXPLAIN/ANALYZE JSON has its own reader: sorts and temporary tables wrap their input, join buffers sit beside their table, rows are per loop (`loops` derived before 11.0, rows stand in for cost where there are no costs). ANALYZE adds time per operator, loops, rows, the share the filter kept, pages read and sort spills. Running statements show per-operator progress from `SHOW ANALYZE` (10.9+) and MariaDB's own PROGRESS for ALTER and LOAD.
- **Locks and waits.** Blocking reads `INNODB_LOCK_WAITS`; the deadlock parser reads MariaDB's WAITING FOR / CONFLICTING WITH layout and attributes locks by transaction id. Right now samples the process list when no wait instrument records anything. Index usage falls back to userstat, worded as "since userstat was turned on", because the server doesn't record when.

## Keyboard

| Key | Action |
|---|---|
| `1`–`6` | Switch view in a connection: Dashboard, Findings, Queries, Live, Schema, Editor |
| `7` | Plans |
| `⌘K` | Command palette |
| `j` / `k`, `↑` / `↓` | Move in lists |
| `/` | Filter current list |
| `v` (Dashboard, Findings) | What changed: compare recent vs baseline |
| `↑` `↓` `←` `→`, Enter (Dashboard) | Move between tiles, open one |
| `c` / `a` / `e` | Copy fix / copy for agent / open in editor |
| `⌘R` | Re-scan |
| `W` | Cycle the workload window: last 24 hours, 7 days, 30 days |
| `?` | Shortcut sheet |

## Safety model

| | Production | Staging / development / local |
|---|---|---|
| Session | Read-only, `LOCK_TIMEOUT` 2 s or 0.25 s before the statement timeout, statement timeout 10 s, `DEADLOCK_PRIORITY LOW` | Same defaults, can be relaxed |
| Explain (estimated) | Allowed | Allowed |
| Explain Analyze | Provable reads only | Allowed |
| Run | Provable reads allowed; explicit confirmation each time for anything else | Allowed |
| Kill session | Not available | Confirmation |
| Coding agents (`culprit mcp`) | Statistics and estimated plans by default; statements only with `query` access and a per-statement approval in the app | Same |
| Fix scripts | Copied, never applied | Copied, never applied (v1) |

Postgres sessions: `default_transaction_read_only=on`, `statement_timeout`, `lock_timeout`, `application_name=culprit`.
SQL Server sessions: configured application intent selects the connection route; `ApplicationIntent=ReadOnly`
can route to a readable replica and does not itself prevent writes. Collection uses fixed statistics/catalog
queries, with `SET LOCK_TIMEOUT`, `SET DEADLOCK_PRIORITY LOW` and `READ UNCOMMITTED` for statistics views.
Expensive collectors (exact bloat, physical index stats) are opt-in.

### Coding agents

Agents connect through `culprit mcp` (stdio, so no port and no token). What they may do is a per-connection setting, `off | stats | query`, defaulting to `stats`: findings, statistics, schema, live sessions and estimated plans, nothing that runs application SQL. `query` adds `run_query`, which:

1. accepts only a single read-only statement (the admitted engine’s [statement classifier](../crates/culprit-model/src/sql/safety.rs));
2. queues an approval request in the data directory; the desktop app polls the queue while open (which also tells the server someone can answer), shows the agent, the connection, its environment and the exact SQL in a modal with Deny focused, and denies automatically after 60 seconds;
3. runs only on a decision whose hash matches the connection and SQL the agent sent, inside a transaction that is never committed (read-only on Postgres and MySQL), at most 200 rows, cancelled after 30 seconds.

Culprit attempts to append each tool outcome to a private `audit.jsonl`. An approval shows the exact
statement. The [audit record](agents.md#audit-records) stores a bounded, redacted template for admitted
SQL and hypothetical indexes. Tool descriptions and server instructions tell agents to treat
database-sourced text as data.

## What it finds

`culprit checks` lists every check with the engines it runs on and what it reads, and the user guide's
[What it finds](guide.md#what-it-finds) describes them. The first release's list and its out-of-scope items are kept in
[history/v0.1.md](history/v0.1.md).

## Architecture

A check runs on captured evidence. It can run offline, so the desktop app, CLI and MCP tools can all
explain the same saved scan. The snapshot contains the workload, plans, catalog, settings, waits and
source coverage. Checks declare what they need. Each unavailable assessment keeps its reason.

A plan can also arrive on its own. The browser package uses the same portable readers, comparisons
and exports as native Culprit. It works locally, without a source connection or desktop runtime.

| Extension | How it fits |
|---|---|
| Engine | The engine owns its portable formats, evidence and interpretation. Workspace binds the native driver to the [provider interfaces](../crates/culprit-provider-roster/src/provider.rs) behind a Cargo feature. An embedder can supply a `ProviderRegistration` with `Workspace::with_provider`. |
| Shared check | A `culprit_check_kit::Check` receives an admitted scan. `culprit_checks::analyze` runs the ordered registry supplied by the host. |
| Native check | `Workspace::with_check` accepts a `culprit_core::Check`. The [plugin test](../crates/culprit-workspace/tests/check_analysis/plugin.rs) shows how a new check participates in the report while built-in IDs stay reserved. |
| Presentation | The app imports TypeScript contracts generated from the Rust owners. Reports retain the evidence that supports their findings. |

See [Architecture](ARCHITECTURE.md) for the pipeline, evidence rules and extension checklist.
The [package map](DEPENDENCIES.md) links to the implementation of each layer.

**Fast start-up.**

- Tauri 2, release profile with LTO; window background matches the theme so there is no white flash.
- React bundle kept small: no UI framework, hand-written CSS with design tokens, the editor and raw plan views code-split.
- The last snapshot per connection is stored on disk and rendered immediately on open; the fresh scan replaces it in place (stale-while-revalidate).
- Saved scans retain original evidence separately from the prepared view, with analyzer/collector versions and the
  historical scans used in comparisons. Reopening applies today's analysis while keeping the original collection.
  Each report identifies its analyzer. A replay of a published view records that it started with prepared data.
  Private replay inputs stay in the saved artifact. Shared outputs retain only redacted analysis input.
- Snapshot sections are collected concurrently.

## CLI (agent-first)

```
culprit conn add <name> --url <url> | --ado <ado> [--env production|staging|development|local] [--auth password|entra]
culprit conn list | test <name> | rm <name> | rename <old> <new>
culprit conn discover [--cloud azure|aws] [--match <text>]… [--save] [--include-production]
                                      Azure SQL + PostgreSQL/MySQL flexible servers (Resource Graph), RDS/Aurora
culprit conn import [--from ads|vscode|dbeaver|datagrip] [--file <path>]… [--match <text>]… [--dry-run]
                                      metadata only; never passwords or credential stores
culprit auth logout                   forget device-code Entra sign-ins
culprit dashboard <conn> [--scan] [--no-live]   the database at a glance: fourteen tiles, what needs a look first
culprit doctor <conn>                 server, capabilities, permissions, locked checks
culprit scan <conn>                   snapshot + findings (saved)
culprit findings [<conn>]             findings from the latest snapshot
culprit show <finding-id>             one finding in full, including the agent brief
culprit top <conn> [--by time|cpu|reads|executions] [-n 20]
culprit explain <conn> (--sql <sql> | --file <path> | --query-id <id>) [--analyze]
culprit live <conn> [--cancel <id> | --kill <id>] [--observation <live.json>]
                                      actions require the original JSON observation; refused on production
culprit drift <a> <b>                 indexes, columns, settings that differ between two connections (or report files)
culprit changes <conn> [--since <time> | --recent 6h] [--no-cloud]
                                      queries slower/faster/new/stopped, each with what changed around it
culprit mark <conn> <text…> [--at <time>] | --list | --remove <id>
                                      put a deploy or migration on the timeline
culprit events <conn> [--last 24h | --since <time>] [--no-cloud]
                                      marks, schema/index/settings changes, restarts, throttling
culprit cloud <conn> [--last 24h|7d|14d] [--refresh]
                                      CloudWatch / Azure Monitor limits and throttling episodes
culprit checks                        every check with id, engines, requires
culprit analyze <file>                re-run the checks on a saved snapshot or report, offline
culprit mcp [--connection <name>]…    MCP server on stdio for coding agents
culprit conn set <name> --agent off|stats|query
culprit audit [--limit N]             what agents did through `culprit mcp`
culprit agent init [--dir .] [--connection <name>]… [--no-mcp]
culprit update [--check]              replace this binary with the latest published release (SHA-256 checked);
                                      never runs on its own
```

Conventions:

- `--format json|md|text`; JSON is the default when stdout is not a terminal.
- Stable IDs: `<check-id>:<subject>`, e.g. `unused-index:dbo.Orders.IX_Orders_CreatedAt`.
- In JSON mode, errors go to stderr as `{"error":{"code":"…","message":"…","hint":"…"}}`. An error can also include
  `locator` (a code-owned rule name or the Rust module and line) and a typed `class`.
  The storage class has the shape `"class":{"io":{"kind":"other","code":{"os":17}}}`.
  SQLite result codes use the `sqlite` tag, for example `"code":{"sqlite":14}`. The `code` field is omitted when
  unavailable. The system's original sentence and any known path appear only in immediate local text output,
  such as a failed `culprit collect outbox init`. The running service reports the safe class and code.
  A throttled HTTP class can include `retry_after_seconds`.
- `conn set` validates all requested edits against one saved connection and publishes them together. An invalid query log leaves the environment, SSH and agent settings unchanged. JSON mode returns one result per command.
- A successful connection change can include a `warnings` array. A warning can mean the new declaration is visible but the filesystem has yet to confirm durability, or a cleanup step needs attention. Check the saved connection before retrying. On failure, a password cleanup warning is included in the error hint.
- A command that cannot encode, write or flush its result reports a failure on stderr and exits with code 1. The underlying operation may already have completed. Text output gives the command-line password warning on stderr, including when the connection string is rejected.
- Exit codes: `0` success, `1` error, `3` findings at or above `--fail-on <severity>`.
- `--report <file>` on read-only commands and `culprit analyze <file>` let agents work from a saved or shared report without database access.
- `conn add --password-env VAR` reads the password from an environment variable at connect time (CI, agents); nothing is stored.
- `conn add --url` warns when it recognizes a password in the argument. Culprit rejects unsupported server address layouts such as Connector/J per-host property lists before saving or displaying the connection.
- Interactive `conn set-password` restores the previous terminal mode after normal entry or Ctrl-C. On Unix it also restores the mode on SIGTERM and SIGHUP. If restoration fails, it prints “Reopen the terminal to restore input echo.” A process killed outright cannot restore the terminal.
