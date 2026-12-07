//! SQL Server lock escalations over admitted index and statement evidence.

use culprit_check_kit::{
    CheckDecl, Contributed, Decision, Diagnosis, Scan, Verdict, Wording, Words,
    evidence::{Requirement, counter_rate_per_day_since},
    query_health::{per_execution, since_start_severity},
    statement_handle::Handle,
};
use culprit_model::{
    CheckId, EngineOwners, EngineRefusal, Fix, Platform, ResetMarker, Result, ServerInfo, Severity, Unit,
    finding::{Actionability, Category, Confidence, FindingRole, QueryRef, SubjectKind, VerificationBasis},
    format, key, t,
    workload::QueryStat,
};
use std::{collections::BTreeMap, sync::LazyLock};

use super::pressure_checks as kit;

pub fn declaration() -> CheckDecl {
    let mut declaration =
        kit::declaration(CheckId::parse("lock-escalations").expect("declared check ID"), Category::Indexes);
    declaration.requires = &[Requirement::Source("index contention")];
    declaration.refine_role = Some(FindingRole::LockEscalations);
    declaration
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(declaration);

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EscalationRead {
    pub earlier: Option<String>,
    pub saved_baseline: bool,
    pub minutes: Option<u32>,
    pub row_versioning: bool,
    pub indexes: Vec<EscalationIndex>,
    pub tables: Vec<TableReading>,
}

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EscalationIndex {
    pub schema: String,
    pub table: String,
    pub reset: ResetMarker,
    pub escalations: f64,
    pub waits: f64,
    pub wait_ms: f64,
}

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TableReading {
    pub schema: String,
    pub table: String,
    pub delta: Option<f64>,
    pub writes: Vec<(usize, BulkWrite)>,
    pub reads: Vec<(usize, Option<KeepsLocks>)>,
    pub foreign_keys: Vec<ParentForeignKey>,
}

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ParentForeignKey {
    pub columns: Vec<String>,
    pub parent: String,
    pub parent_writes: Vec<usize>,
}

pub struct LockEscalationsDiagnosis {
    evidence: Contributed<EscalationRead>,
    handle: fn(&QueryStat) -> Handle,
}

impl LockEscalationsDiagnosis {
    pub fn bind(evidence: Contributed<EscalationRead>, handle: fn(&QueryStat) -> Handle) -> Self {
        Self { evidence, handle }
    }
}

impl Diagnosis for LockEscalationsDiagnosis {
    type Case<'s> = EscalatedTable<'s>;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(escalated_tables(scan, scan.contribution(&self.evidence)?)?.into_iter().map(decision).collect())
    }
    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }
    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case, self.handle)
    }
}

culprit_check_kit::diagnose!(LockEscalationsDiagnosis);

pub fn keeps_row_locks(
    has_hint: bool,
    key_lookup: bool,
    plan_xml: Option<&str>,
    row_versioning: bool,
) -> Option<KeepsLocks> {
    if has_hint {
        return Some(KeepsLocks::Hint);
    }
    let prefetches = plan_xml
        .is_some_and(|plan| plan.contains("WithUnorderedPrefetch=\"1\"") || plan.contains("WithOrderedPrefetch=\"1\""));
    (!row_versioning && key_lookup && prefetches).then_some(KeepsLocks::Prefetch)
}

fn largest_first(a: &QueryStat, b: &QueryStat) -> std::cmp::Ordering {
    rows_per_run(b)
        .unwrap_or(0.0)
        .total_cmp(&rows_per_run(a).unwrap_or(0.0))
        .then(b.total_time_ms.total_cmp(&a.total_time_ms))
}

fn days_between(from: &str, to: &str) -> Option<f64> {
    Some((format::epoch_seconds(to)? - format::epoch_seconds(from)?) / 86_400.0)
}

/// SQL Server considers escalating once one statement holds about this many locks on one index.
const ESCALATION_THRESHOLD: f64 = 5_000.0;

/// Escalations a day over a declared native reset window that make a first scan's finding High (one a day: something recurring)
/// or Medium (one a week). Fewer may all be old.
const ESCALATIONS_HIGH_PER_DAY: f64 = 1.0;
const ESCALATIONS_MEDIUM_PER_DAY: f64 = 1.0 / 7.0;

#[derive(Default)]
struct TableEscalations {
    escalations: f64,
    lock_waits: f64,
    lock_wait_ms: f64,
    reset: Option<ResetMarker>,
}

/// The Extended Events session the lock-escalations fix starts, so the next escalation is kept with its statement.
/// Culprit never starts it; a later Culprit can read it by this name.
const ESCALATION_SESSION: &str = "culprit_lock_escalation";

/// The SQL that starts [`ESCALATION_SESSION`] and reads what it caught: per database on Azure SQL Database, where a
/// session can't see other databases, per server (filtered to `database`) elsewhere.
fn escalation_session_sql(database: &str, azure_sql_database: bool) -> Option<String> {
    let (sessions, targets, filter, startup) = if azure_sql_database {
        ("sys.dm_xe_database_sessions", "sys.dm_xe_database_session_targets", String::new(), "")
    } else {
        let database = culprit_mssql_portable::quote_unicode_string(database).ok()?;
        (
            "sys.dm_xe_sessions",
            "sys.dm_xe_session_targets",
            format!("\n    WHERE sqlserver.database_name = {database}"),
            "\nWITH (STARTUP_STATE = ON)",
        )
    };
    let session_literal = culprit_mssql_portable::quote_unicode_string(ESCALATION_SESSION).ok()?;
    // One session catches the escalations on every table: each table's finding starts the same one, once.
    let start = crate::error_capture::event_session_sql(
        ESCALATION_SESSION,
        azure_sql_database,
        &format!(
            "ADD EVENT sqlserver.lock_escalation (\n    \
                 SET collect_statement = 1\n    \
                 ACTION (sqlserver.sql_text, sqlserver.client_app_name){filter})\n\
             ADD TARGET package0.ring_buffer{startup}"
        ),
    )
    .ok()?;
    let stop = crate::error_capture::event_session_drop(ESCALATION_SESSION, azure_sql_database).ok()?;
    Some(format!(
        "-- SQL Server doesn't record which statement escalated: this session keeps the next ones with their statement.\n\
         -- It catches them on every table, so another table's finding starts this same session: once is enough.\n\
         {start}\n\
         \n\
         -- Then read what it caught\n\
         SELECT e.x.value('@timestamp', 'datetime2') AS at_utc,\n       \
                OBJECT_NAME(e.x.value('(data[@name=\"object_id\"]/value)[1]', 'int')) AS table_name,\n       \
                e.x.value('(data[@name=\"escalated_lock_count\"]/value)[1]', 'int') AS locks,\n       \
                e.x.value('(data[@name=\"statement\"]/value)[1]', 'nvarchar(max)') AS statement,\n       \
                e.x.value('(action[@name=\"client_app_name\"]/value)[1]', 'nvarchar(256)') AS app\n  \
           FROM (SELECT CAST(t.target_data AS xml) AS d\n          \
                   FROM {targets} t\n          \
                   JOIN {sessions} s ON s.address = t.event_session_address\n         \
                  WHERE s.name = {session_literal} AND t.target_name = N'ring_buffer') r\n \
          CROSS APPLY r.d.nodes('RingBufferTarget/event') e(x);\n\
         \n\
         {stop}"
    ))
}

/// Why a read keeps its row locks until it ends, which is how a read escalates.
#[derive(Clone, Copy, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum KeepsLocks {
    /// It asks for a locking hint (HOLDLOCK, UPDLOCK…): kept until its transaction ends.
    Hint,
    /// Its plan prefetches its key lookups on the table: kept until the statement ends.
    Prefetch,
}

/// Counting for less than a day: how long, as every escalation counted is that recent.
#[derive(Clone, Copy)]
enum CountedFor {
    Hours(f64),
    Minute,
    Minutes(f64),
}

/// A table whose row or page locks SQL Server escalated to a lock on the whole table, and what the counters establish.
pub struct EscalatedTable<'s> {
    server: &'s ServerInfo,
    taken_at: &'s str,
    schema: String,
    table: String,
    counts: TableEscalations,
    /// The earlier comparable scan, and the escalations since it.
    new: Option<(String, f64)>,
    /// None since the earlier scan: history.
    historical: bool,
    /// Without an earlier scan, the escalations a day over a declared reset window, over an hour or more of counting.
    first_scan_rate: Option<f64>,
    /// Counting for less than a day.
    counted_for: Option<CountedFor>,
    /// The writes to the table that change the most rows a run.
    writes: Vec<&'s QueryStat>,
    /// With none, its reads that return the most rows a run, those that keep their row locks first.
    reads: Vec<(&'s QueryStat, Option<KeepsLocks>)>,
    /// Unindexed foreign key on this child table whose parent deletes/updates scan it in full.
    unindexed_fk: Option<UnindexedParentFk<'s>>,
    rcsi: bool,
    /// The likeliest write changes thousands of rows a run: the loop is the fix, in its verb.
    bulk: Option<BulkWrite>,
    severity: Severity,
    /// Totals that establish no new increase in the window: said, not graded.
    informational: bool,
}

struct UnindexedParentFk<'s> {
    fk_columns: String,
    parent: String,
    parent_writes: Vec<&'s QueryStat>,
}

/// The verb of a write that changes thousands of rows a run, for the batching loop its fix shows.
#[derive(Clone, Copy, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum BulkWrite {
    Delete,
    Update,
    Other,
}

fn rows_per_run(q: &QueryStat) -> Option<f64> {
    q.rows.map(|r| per_execution(r, q.executions))
}

fn escalated_tables<'s>(scan: &Scan<'s>, evidence: &EscalationRead) -> Result<Vec<EscalatedTable<'s>>> {
    let mut by_table = BTreeMap::<(&str, &str), TableEscalations>::new();
    for index in &evidence.indexes {
        if index.escalations <= 0.0 {
            continue;
        }
        let table = by_table.entry((&index.schema, &index.table)).or_default();
        table.reset = Some(match table.reset.take() {
            None => index.reset.clone(),
            Some(reset) if reset == index.reset => reset,
            _ => ResetMarker::Unknown,
        });
        table.escalations += index.escalations;
        table.lock_waits += index.waits;
        table.lock_wait_ms += index.wait_ms;
    }
    let taken_at = scan.taken_at().as_str();
    let workload = scan.base().fields().workload.as_ref();
    let rcsi = evidence.row_versioning;
    let mut cases: Vec<EscalatedTable<'_>> = by_table
        .into_iter()
        .map(|((schema, table), counts)| {
            // Counting for less than a day: every escalation counted is that recent ("3 minutes", "5 hours").
            let counted_for = counts
                .reset
                .as_ref()
                .and_then(|reset| days_between(reset.at()?, taken_at))
                .filter(|days| *days >= 0.0)
                .filter(|d| *d < 1.0)
                .map(|d| match d * 24.0 {
                    h if h >= 1.5 => CountedFor::Hours(h.round()),
                    h => match (h * 60.0).round().max(1.0) {
                        1.0 => CountedFor::Minute,
                        m => CountedFor::Minutes(m),
                    },
                });
            // How many since the earlier scan, when there is one to compare with and the counts compare.
            // A zero delta over only a fraction of the selected window (for example, a scan taken a minute or a few
            // hours ago before selecting 1h, 6h, 24h, 7d or 30d) does not establish that nothing escalated in the window.
            let table_evidence = evidence
                .tables
                .iter()
                .find(|row| row.schema == schema && row.table == table)
                .ok_or(EngineRefusal::InvalidSource)?;
            let new = table_evidence.delta.and_then(|count| {
                let at = evidence.earlier.as_deref()?;
                if count == 0.0
                    && evidence.saved_baseline
                    && let Some(minutes) = evidence.minutes
                    && days_between(at, taken_at)? * 24.0 < f64::from(minutes) / 60.0 * 0.8
                {
                    return None;
                }
                Some((at, count))
            });
            let historical = new.is_some_and(|(_, n)| n == 0.0);
            // Without one, use only an explicit native reset epoch covering an hour or more.
            let first_scan_rate = if new.is_none() {
                counts
                    .reset
                    .as_ref()
                    .and_then(|reset| counter_rate_per_day_since(Some(counts.escalations), reset, scan.taken_at()))
            } else {
                None
            };
            let queries = |position| -> Result<&QueryStat> {
                workload.and_then(|w| w.queries.get(position)).ok_or_else(|| EngineRefusal::InvalidSource.into())
            };
            let mut candidates = table_evidence
                .writes
                .iter()
                .map(|(position, verb)| Ok((queries(*position)?, *verb)))
                .collect::<Result<Vec<_>>>()?;
            candidates.sort_by(|(a, _), (b, _)| largest_first(a, b));
            candidates.truncate(3);
            // Without a write or a measured escalation in this window, qualify reads separately.
            let mut reads = Vec::new();
            if candidates.is_empty() && !historical {
                for (position, keeps) in &table_evidence.reads {
                    reads.push((queries(*position)?, *keeps));
                }
                reads.sort_by(|(a, keeps_a), (b, keeps_b)| {
                    keeps_b
                        .is_some()
                        .cmp(&keeps_a.is_some())
                        .then(rows_per_run(b).unwrap_or(0.0).total_cmp(&rows_per_run(a).unwrap_or(0.0)))
                });
                reads.truncate(3);
            }
            let unindexed_fk = if candidates.is_empty() && reads.is_empty() && !historical {
                let mut candidates = Vec::new();
                for fk in &table_evidence.foreign_keys {
                    let mut parent_writes =
                        fk.parent_writes.iter().map(|position| queries(*position)).collect::<Result<Vec<_>>>()?;
                    parent_writes.sort_by(|a, b| largest_first(a, b));
                    parent_writes.truncate(3);
                    candidates.push(UnindexedParentFk {
                        fk_columns: fk.columns.join(", "),
                        parent: fk.parent.clone(),
                        parent_writes,
                    });
                }
                candidates.sort_by_key(|fk| std::cmp::Reverse(fk.parent_writes.len()));
                candidates.into_iter().next()
            } else {
                None
            };
            // One escalation is a lock on the whole table: every other writer waited for it, however briefly. New ones
            // since the previous scan are High; old ones with none since are history: worth preventing, not an
            // emergency. Without an earlier scan the count keeps no time, so only a measured rate raises it.
            let mut severity = match new {
                Some(_) if historical => Severity::Low,
                Some(_) => Severity::High,
                None => since_start_severity(first_scan_rate, ESCALATIONS_HIGH_PER_DAY, ESCALATIONS_MEDIUM_PER_DAY),
            };
            let out_of_window = new.is_some_and(|(at, _)| {
                !days_between(at, taken_at).is_some_and(|days| {
                    days >= 0.0 && evidence.minutes.is_none_or(|minutes| days * 1440.0 <= f64::from(minutes) * 1.25)
                })
            });
            let informational = !historical && (out_of_window || (new.is_none() && severity == Severity::Low));
            if informational {
                severity = Severity::Low;
            }
            // The loop is the fix for a statement that changes thousands of rows at once. When every write in the
            // query history changes a few rows a run, the one that escalated isn't among them: finding it comes first.
            let bulk = candidates
                .first()
                .filter(|(query, _)| rows_per_run(query).is_some_and(|rows| rows >= ESCALATION_THRESHOLD / 5.0))
                .map(|(_, verb)| *verb);
            let writes = candidates.into_iter().map(|(query, _)| query).collect();
            Ok(EscalatedTable {
                server: scan.server(),
                taken_at,
                schema: schema.to_owned(),
                table: table.to_owned(),
                counts,
                new: new.map(|(at, count)| (at.to_owned(), count)),
                historical,
                first_scan_rate,
                counted_for,
                writes,
                reads,
                unindexed_fk,
                rcsi,
                bulk,
                severity,
                informational,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    cases.sort_by(|a, b| {
        culprit_check_kit::severity_score(b.severity)
            .total_cmp(&culprit_check_kit::severity_score(a.severity))
            .then(format!("{}.{}", a.schema, a.table).cmp(&format!("{}.{}", b.schema, b.table)))
    });
    Ok(cases)
}

/// Rows a run as whole rows past a handful and to a tenth below it, so 252 rows in 257 runs reads "1 row" next to
/// another statement's "1 row", not "1.0 rows".
fn rows_words(rows: f64) -> String {
    let n = if rows >= 10.0 { rows.round() } else { (rows * 10.0).round() / 10.0 };
    t!("check.lock_escalations.rows", n = n, count = format::count(n))
}

fn verdict(case: &EscalatedTable<'_>) -> Verdict {
    let actionability = if case.informational {
        Actionability::Information
    } else if case.historical {
        Actionability::History
    } else {
        Default::default()
    };
    Verdict { actionability, ..kit::verdict(Category::Indexes, case.severity, Confidence::High) }
}

fn metrics(case: &EscalatedTable<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let (t, new) = (&case.counts, case.new.as_ref());
    let mut metrics = vec![kit::metric(key!("check.lock_escalations.metric.escalations"), t.escalations, Unit::Count)];
    if let Some((_, n)) = new {
        metrics.push(kit::metric(key!("check.lock_escalations.metric.since_previous"), *n, Unit::Count));
    }
    if t.lock_waits >= 1.0 {
        metrics.push(kit::metric(key!("check.lock_escalations.metric.lock_waits"), t.lock_waits, Unit::Count));
        metrics.push(kit::metric(key!("check.lock_escalations.metric.time_waiting"), t.lock_wait_ms, Unit::Ms));
    }
    metrics
}

fn last_seen<'a>(case: &'a EscalatedTable<'_>) -> Option<&'a str> {
    case.writes.first().or(case.reads.first().map(|(query, _)| query)).and_then(|query| query.last_seen.as_deref())
}

fn decision(case: EscalatedTable<'_>) -> Decision<EscalatedTable<'_>> {
    let table = format!("{}.{}", case.schema, case.table);
    let mut decided = kit::decision(case, &table, SubjectKind::Table, &table);
    let case = &decided.case;
    decided.facts.advice.diagnostic_cleanup = true;
    decided.evidence.verification_basis = VerificationBasis::CounterChange;
    decided.evidence.metrics = metrics(case);
    decided.evidence.queries = case
        .writes
        .iter()
        .copied()
        .chain(case.reads.iter().map(|(query, _)| *query))
        .chain(case.unindexed_fk.iter().flat_map(|fk| fk.parent_writes.iter().copied()))
        .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
        .collect();
    decided.evidence.last_seen = last_seen(case).and_then(|at| culprit_model::UtcInstant::parse(at).ok());
    if case.historical {
        decided.tense = culprit_check_kit::Tense::Historical;
    }
    decided
}

fn words(wording: &Wording<'_>, e: &EscalatedTable<'_>, handle: fn(&QueryStat) -> Handle) -> Words {
    let (schema, table, t, new, historical) = (&e.schema, &e.table, &e.counts, e.new.as_ref(), e.historical);
    let mut f = Words { metric_labels: kit::metric_labels(&metrics(e)), ..Default::default() };
    let started = t.reset.as_ref().and_then(|reset| reset.at());
    let azure = e.server.on(Platform::AzureSqlDatabase);
    let since_start = match started {
        Some(at) => t!("check.lock_escalations.since_started", date = format::friendly_date(at, e.taken_at)),
        None => t!("check.lock_escalations.since_loaded"),
    };
    let started_on = started.map(format::when_phrase);
    let (total, total_n) = (format::count(t.escalations), t.escalations);
    let mut summary = Vec::new();
    match new {
        Some((b, n)) if *n > 0.0 => {
            f.title = t!(
                "check.lock_escalations.title.new",
                table = table.as_str(),
                n = *n,
                count = format::count(*n),
                since = format::short_when(b)
            );
            summary.push(t!(
                "check.lock_escalations.summary.new",
                table = table.as_str(),
                n = *n,
                count = format::count(*n),
                when = format::when_phrase(b)
            ));
            summary.push(if *n < t.escalations {
                t!("check.lock_escalations.summary.counted_in_all", total = &total, since = &since_start)
            } else {
                t!("check.lock_escalations.summary.all_after", total = &total, since = &since_start)
            });
        }
        Some((b, _)) => {
            f.title = t!(
                "check.lock_escalations.title.none_since",
                table = table.as_str(),
                n = total_n,
                count = &total,
                since_start = &since_start,
                since = format::short_when(b)
            );
            let when = format::when_phrase(b);
            summary.push(match started_on.as_deref() {
                Some(on) => {
                    t!(
                        "check.lock_escalations.summary.history_started_on",
                        on = on,
                        table = table.as_str(),
                        when = when
                    )
                }
                None => t!("check.lock_escalations.summary.history", table = table.as_str(), when = when),
            });
        }
        None => {
            f.title = t!(
                "check.lock_escalations.title.first",
                table = table.as_str(),
                n = total_n,
                count = &total,
                since = &since_start
            );
            let since = started_on
                .as_deref()
                .map(|on| t!("check.lock_escalations.since_it_started", on = on))
                .unwrap_or_else(|| since_start.clone());
            summary.push(match e.counted_for {
                Some(counted) => {
                    let ago = match counted {
                        CountedFor::Hours(h) => t!("check.lock_escalations.ago.hours", hours = format!("{h}")),
                        CountedFor::Minute => t!("check.lock_escalations.ago.minute"),
                        CountedFor::Minutes(m) => t!("check.lock_escalations.ago.minutes", minutes = format!("{m}")),
                    };
                    t!(
                        "check.lock_escalations.summary.first_recent",
                        table = table.as_str(),
                        n = total_n,
                        count = &total,
                        since = &since,
                        ago = ago
                    )
                }
                None => {
                    t!(
                        "check.lock_escalations.summary.first",
                        table = table.as_str(),
                        n = total_n,
                        count = &total,
                        since = &since
                    )
                }
            });
            // Without an earlier scan, only how often they happened on average says whether they recur.
            summary.push(match e.first_scan_rate {
                Some(r) if r >= ESCALATIONS_HIGH_PER_DAY => t!("check.lock_escalations.summary.daily"),
                Some(r) if r >= ESCALATIONS_MEDIUM_PER_DAY => t!("check.lock_escalations.summary.weekly"),
                Some(_) => t!("check.lock_escalations.summary.rarely"),
                None if e.counted_for.is_some() => t!("check.lock_escalations.summary.too_recent"),
                None => t!("check.lock_escalations.summary.unknown_window"),
            });
        }
    }
    summary.push(t!("check.lock_escalations.summary.attempts"));
    let writes = &e.writes;
    let reads = &e.reads;
    summary.push(if historical {
        if writes.is_empty() {
            t!("check.lock_escalations.suspects.history_no_writes")
        } else {
            t!("check.lock_escalations.suspects.history_writes")
        }
    } else {
        match writes.first() {
            Some(q) => match rows_per_run(q) {
                Some(rows) if rows >= ESCALATION_THRESHOLD / 5.0 => t!(
                    "check.lock_escalations.suspects.likeliest_write",
                    handle = handle(q).words(),
                    rows = rows_words(rows)
                ),
                _ => t!("check.lock_escalations.suspects.writes"),
            },
            None if !reads.is_empty() => {
                let mut said = vec![
                    t!("check.lock_escalations.suspects.no_writes", table = table.as_str()),
                    if e.rcsi {
                        t!("check.lock_escalations.suspects.reads_rcsi")
                    } else {
                        t!("check.lock_escalations.suspects.reads")
                    },
                ];
                said.push(match reads.first() {
                    Some((q, Some(keeps))) => {
                        let rows = rows_per_run(q)
                            .map(rows_words)
                            .unwrap_or_else(|| t!("check.lock_escalations.rows_unknown"));
                        match keeps {
                            KeepsLocks::Hint => t!(
                                "check.lock_escalations.suspects.likeliest_read_hint",
                                handle = handle(q).words(),
                                rows = rows
                            ),
                            KeepsLocks::Prefetch => t!(
                                "check.lock_escalations.suspects.likeliest_read_prefetch",
                                handle = handle(q).words(),
                                rows = rows
                            ),
                        }
                    }
                    _ => t!("check.lock_escalations.suspects.reads_listed"),
                });
                said.join(" ")
            }
            None if e.unindexed_fk.is_some() => {
                let fk = e.unindexed_fk.as_ref().unwrap();
                t!(
                    "check.lock_escalations.suspects.unindexed_fk",
                    table = table.as_str(),
                    fk_columns = &fk.fk_columns,
                    parent = &fk.parent
                )
            }
            None => t!("check.lock_escalations.suspects.none"),
        }
    });
    f.summary = summary.join(" ");
    f.query_notes =
        writes
            .iter()
            .map(|q| rows_per_run(q).map(|rows| t!("check.lock_escalations.note.changes", rows = rows_words(rows))))
            .chain(reads.iter().map(|(q, keeps)| {
                rows_per_run(q).map(|rows| match keeps {
                    Some(KeepsLocks::Hint) => t!("check.lock_escalations.note.returns_hint", rows = rows_words(rows)),
                    Some(KeepsLocks::Prefetch) => {
                        t!("check.lock_escalations.note.returns_prefetch", rows = rows_words(rows))
                    }
                    None => t!("check.lock_escalations.note.returns", rows = rows_words(rows)),
                })
            }))
            .chain(e.unindexed_fk.iter().flat_map(|fk| &fk.parent_writes).map(|q| {
                rows_per_run(q).map(|rows| t!("check.lock_escalations.note.changes", rows = rows_words(rows)))
            }))
            .collect();
    if e.informational {
        f.caveats.push(t!("check.lock_escalations.caveat.no_new_increase"));
    }
    f.impact_label = match new {
        Some((_, n)) if *n > 0.0 => t!("check.lock_escalations.impact.new", n = *n, count = format::count(*n)),
        Some(_) => t!("check.lock_escalations.impact.none_new", n = total_n, count = &total),
        None => t!("check.lock_escalations.impact.total", n = total_n, count = &total),
    };
    let target = wording.qualified_name(&[schema, table]);
    let session = escalation_session_sql(&e.server.database, azure);
    // The loop in the likeliest statement's own verb: a delete or an update; anything else is the reader's to batch.
    let lp = match e.bulk {
        Some(BulkWrite::Delete) => Some(format!("DELETE TOP (1000) FROM {target} WHERE /* the same filter */;")),
        Some(BulkWrite::Update) => Some(format!(
            "UPDATE TOP (1000) {target} SET /* the same changes */ WHERE /* the same filter, leaving out rows already changed */;"
        )),
        _ => None,
    };
    f.fix = Some(Fix {
        summary: match reads.first() {
            // A read keeps its locks for a reason of its own; the loop is for a write the query history doesn't show.
            Some((_, keeps)) => t!(
                "check.lock_escalations.fix.read",
                session = ESCALATION_SESSION,
                rcsi = if e.rcsi { "on" } else { "off" },
                hint = if *keeps == Some(KeepsLocks::Hint) { "yes" } else { "no" }
            ),
            None if historical => {
                t!("check.lock_escalations.fix.loop_history", table = table.as_str(), session = ESCALATION_SESSION)
            }
            None if e.bulk.is_some() => {
                t!("check.lock_escalations.fix.loop_bulk", table = table.as_str(), session = ESCALATION_SESSION)
            }
            None => t!("check.lock_escalations.fix.loop_unknown", table = table.as_str(), session = ESCALATION_SESSION),
        },
        sql: match (lp, session) {
            (Some(statement), Some(session)) => Some(format!(
                "-- Example only: check lock footprint and required atomicity before batching\n\
                 -- WHILE 1 = 1\n\
                 -- BEGIN\n\
                 --     {statement}\n\
                 --     IF @@ROWCOUNT = 0 BREAK;\n\
                 -- END;\n\
                 \n\
                 {session}"
            )),
            (Some(statement), None) => Some(format!(
                "-- Example only: check lock footprint and required atomicity before batching\n\
                 -- WHILE 1 = 1\n\
                 -- BEGIN\n\
                 --     {statement}\n\
                 --     IF @@ROWCOUNT = 0 BREAK;\n\
                 -- END;"
            )),
            (None, session) => session,
        },
        cost: None,
    });
    f.verify = vec![t!("check.lock_escalations.verify", table = table.as_str())];
    f.caveats.push(t!("check.lock_escalations.caveat.counted_since_loaded"));
    f
}
