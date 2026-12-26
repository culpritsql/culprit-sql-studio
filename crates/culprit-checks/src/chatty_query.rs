//! Material statement round trips over the admitted workload window.

use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, SharedCheck, Tense, Verdict, Wording, Words, WorstCases,
    evidence::{
        MEDIUM_MS_A_DAY, complete_workload, query_stopped,
        requirements::{QueryMeasure, Requirement},
    },
    query_health::totals_basis,
    workload_finding::{QueryImpact, at_least_per_day, number, query_impact, runs_of},
};
use culprit_model::{
    CheckPlans, Fix, GrammarProfile, Profile, Result, SectionProvenance, SequenceAllocationAdvice, ServerInfo,
    Severity, Unit, WorkloadKind,
    finding::{
        Category, Confidence, ElapsedTimeExplanation, FindingFacts, FindingRole, QueryRef, Subject, SubjectKind,
    },
    format, key, t,
    workload::{QueryStat, ScanSpan, Workload},
};

use culprit_check_kit::recorded_waits::{IntervalHistoryPolicy, LockTotal, RecordedLocks, WaitSource};
use culprit_model::i18n::CatalogKey;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = CheckDecl::new(
        SharedCheck::ChattyQuery,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[Requirement::Query(QueryMeasure::RoundTrips)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.chatty_query.info.title"),
            description: culprit_model::t!("check.chatty_query.info.description"),
        },
    );
    decl.applicability = Applicability::OptIn;
    decl.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    decl.refine_role = Some(FindingRole::ChattyQuery);
    decl.work = Some(culprit_model::workload::share::WorkMeasure::Calls);
    decl
});

pub struct ChattyDiagnosis<'a> {
    origin: SectionProvenance,
    plans: CheckPlans<'a>,
    history: IntervalHistoryPolicy,
}

impl<'a> ChattyDiagnosis<'a> {
    pub fn bind(origin: SectionProvenance, plans: CheckPlans<'a>, history: IntervalHistoryPolicy) -> Self {
        Self { origin, plans, history }
    }
}

impl Diagnosis for ChattyDiagnosis<'_> {
    type Case<'s> = ChattyQuery<'s>;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(4))
    }
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        scan.require_origin(&self.origin)?;
        Ok(chatty_queries(scan, self.plans, self.history).into_iter().map(decision).collect())
    }
    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: DECLARATION.category,
            severity: case.severity,
            confidence: Confidence::Medium,
            actionability: Default::default(),
        }
    }
    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case, self.history)
    }
}

culprit_check_kit::diagnose!(ChattyDiagnosis<'_>);

fn decision(case: ChattyQuery<'_>) -> Decision<ChattyQuery<'_>> {
    let subject_key = case.query.id.clone();
    let subject = Subject { kind: SubjectKind::Query, name: subject_key.clone() };
    let evidence = Evidence {
        impact: ImpactEvidence {
            score: ScoreBasis::Explicit(case.score),
            db_time_share: Some(case.impact.share),
            time_ms_per_day: case.impact.per_day_ms,
        },
        queries: vec![QueryRef { id: subject_key.clone(), plan_node: None, note: None }],
        metrics: measures(&case).into_iter().map(|metric| metric.evidence).collect(),
        ..Default::default()
    };
    let mut facts = FindingFacts::default();
    facts.advice.running_totals_explained = !case.workload.is_windowed();
    let tense = if case.past { Tense::Historical } else { Tense::Current };
    Decision { case, subject_key, subject, evidence, facts, tense, rate_basis: Default::default() }
}

#[derive(Clone, Copy)]
enum MetricLabel {
    Catalog(&'static str),
    Over(&'static str),
    RunsOver,
    ShareOver,
}
struct Measurement {
    evidence: MetricEvidence,
    label: MetricLabel,
}
impl Measurement {
    fn new(label: MetricLabel, value: f64, unit: Unit) -> Self {
        Self { label, evidence: MetricEvidence { key: None, value: MetricValue::Number { value, unit } } }
    }
    fn keyed(key: &'static str, value: f64, unit: Unit) -> Self {
        Self { label: MetricLabel::Catalog(key), evidence: number(key, value, unit) }
    }
    fn label(&self, workload: &Workload) -> String {
        match self.label {
            MetricLabel::Catalog(key) => culprit_model::i18n::t(key, &[]),
            MetricLabel::Over(key) => {
                t!("common.metric.over", label = culprit_model::i18n::t(key, &[]), span = workload.window_phrase())
            }
            MetricLabel::RunsOver => t!("check.chatty_query.metric.runs_per_day_over", over = workload.window_phrase()),
            MetricLabel::ShareOver => t!("check.chatty_query.metric.share_over", over = workload.window_phrase()),
        }
    }
}

fn measures(case: &ChattyQuery<'_>) -> Vec<Measurement> {
    use MetricLabel::{Catalog, Over, RunsOver, ShareOver};
    let workload = case.workload;
    let q = case.query;
    let mut metrics = Vec::new();
    if let Some(runs) = case.per_day_runs {
        let label = if case.scans.is_some() {
            key!("check.chatty_query.metric.runs_per_day_scans")
        } else {
            key!("check.chatty_query.metric.runs_per_day")
        };
        metrics.push(Measurement::new(Catalog(label), runs, Unit::Count));
    } else if case.burst {
        metrics.push(Measurement::keyed(key!("common.metric.runs"), q.executions, Unit::Count));
    }
    if let Some(scans) = case.scans.filter(|scans| !scans.is_recent(q))
        && scans.runs_differ(workload, q)
        && let Some(runs) = workload.per_day(q.executions)
    {
        metrics.push(Measurement::new(RunsOver, runs, Unit::Count));
    }
    let label = if case.scans.is_some() {
        key!("check.chatty_query.metric.share_scans")
    } else {
        key!("check.chatty_query.metric.share")
    };
    metrics.push(Measurement::new(Catalog(label), case.exec_share, Unit::Ratio));
    if case.scans.is_some_and(|scans| !scans.is_recent(q) && scans.runs_share_differs(workload, q)) {
        metrics.push(Measurement::new(ShareOver, q.executions / workload.total_executions, Unit::Ratio));
    }
    let mean = workload.statement_mean_ms(q);
    let average = key!("common.metric.average_duration");
    if let Some(scans) = workload.scans_of(q) {
        metrics.push(Measurement::new(Catalog(key!("common.metric.average_duration_over_scans")), mean, Unit::Ms));
        if !scans.is_recent(q) && scans.mean_differs(q) {
            metrics.push(Measurement::new(Over(average), q.mean_time_ms, Unit::Ms));
        }
    } else {
        metrics.push(Measurement::keyed(average, mean, Unit::Ms));
    }
    metrics
}

/// Round trips a day for a chatty statement to be Medium: at about a millisecond each, the minute a day
/// ([`MEDIUM_MS_A_DAY`]) Medium asks of database time.
const MEDIUM_ROUND_TRIPS_A_DAY: f64 = MEDIUM_MS_A_DAY;

/// A tiny statement sent so often that its round trips are the cost, and what its counters establish.
pub struct ChattyQuery<'s> {
    workload: &'s Workload,
    query: &'s QueryStat,
    impact: QueryImpact,
    /// Its share of the statements' runs, over Culprit's scans where they measured it.
    exec_share: f64,
    /// Its runs a day, where they came that way.
    per_day_runs: Option<f64>,
    /// Its runs came in bursts: said by when they came, never a rate a day.
    burst: bool,
    /// It ran in a burst or stopped running: told in the past.
    past: bool,
    /// Rows a run changed (a write) or returned (a read).
    rows: f64,
    shape: Shape,
    /// What Culprit's scans measured of it, where they did (not a burst's).
    scans: Option<ScanSpan>,
    /// The rows a run handles are kept only in the source's totals, which span more than its scans.
    rows_counted_over: bool,
    locks: Option<RecordedLocks>,
    severity: Severity,
    score: f64,
}

/// Shapes that look alike in the counters and need different fixes.
enum Shape {
    /// Most runs find nothing: a poll, a check, a miss.
    FindsNothing { writes: bool },
    /// A single-row write: a counter handed out one number at a time, or an update, delete or insert repeated row by
    /// row (or a heartbeat).
    Write(WriteKind),
    /// A read of one key a call (N+1).
    Read,
}

fn chatty_queries<'s>(scan: &Scan<'s>, plans: CheckPlans<'_>, history: IntervalHistoryPolicy) -> Vec<ChattyQuery<'s>> {
    let fields = scan.base().fields();
    let Some(workload) = fields.workload.as_ref() else {
        return Vec::new();
    };
    if workload.total_executions <= 0.0 {
        return Vec::new();
    }
    let complete = complete_workload(workload, &fields.sources);
    let mut chatty: Vec<_> = workload
        .queries
        .iter()
        .enumerate()
        .filter(|(_, q)| {
            // Its share of the runs and its average as every surface states them: over Culprit's scans where they
            // measured it.
            let exec_share = workload.statement_runs_share(q);
            // Busy by the rate it ran at while it ran: a burst by its own total, never "a day" of six seconds.
            let busy = at_least_per_day(workload, q, q.executions, 20_000.0);
            let small = q.rows_handled_per_execution().is_some_and(|r| r <= 2.0) && workload.statement_mean_ms(q) < 5.0;
            small && exec_share >= 0.08 && busy
        })
        .filter_map(|(position, query)| {
            let profile = scan.application_query_profile(position, plans)?;
            (!culprit_model::sql::is_session_statement(&query.text)).then_some((query, profile))
        })
        .map(|(q, profile)| {
            let exec_share = workload.statement_runs_share(q);
            let burst = workload.cadence(q).is_burst();
            let impact = query_impact(workload, &[q]).expect("workload present");
            // Rows changed for a write, rows returned otherwise: MySQL counts a write's rows apart, and returns none.
            let rows = q.rows_handled_per_execution().unwrap_or(1.0);
            let shape = if rows < 0.5 {
                Shape::FindsNothing { writes: q.writes_rows() }
            } else if q.writes_rows() {
                Shape::Write(write_kind(&q.text, profile.grammar()))
            } else {
                Shape::Read
            };
            // Its runs and their share as Culprit's scans measured them, where they did (not a burst's, said by when it
            // ran); the rows a run handles are kept only in the totals, named so beside them.
            let scans = workload.scans_of(q).filter(|_| !burst);
            // A share of the executions is easy to reach on a quiet database; the amount is the round trips: each costs
            // the application about a millisecond in the same region, so Medium asks for the minute a day it asks of
            // database time; a burst's are its own total, never extrapolated to a day.
            let medium = exec_share >= 0.25 && at_least_per_day(workload, q, q.executions, MEDIUM_ROUND_TRIPS_A_DAY);
            ChattyQuery {
                workload,
                query: q,
                exec_share,
                per_day_runs: workload.runs_per_day_of(q),
                burst,
                // A burst, or a statement that stopped running, is told in the past.
                past: burst || query_stopped(workload, q, complete).is_some(),
                rows,
                shape,
                scans,
                rows_counted_over: scans.is_some() && totals_basis(workload, q).is_some(),
                locks: RecordedLocks::from_query(q, history.wait_source(workload.kind())),
                severity: if medium { Severity::Medium } else { Severity::Low },
                score: (culprit_check_kit::share_score(impact.share) + exec_share * 40.0).min(60.0),
                impact,
            }
        })
        .collect();
    // A report lists the first few.
    chatty.sort_by(|a, b| b.score.total_cmp(&a.score));
    chatty
}

fn words(wording: &Wording<'_>, chatty: &ChattyQuery<'_>, history: IntervalHistoryPolicy) -> Words {
    let q = chatty.query;
    let profile = wording.profile();
    let server_name = profile.server_name(wording.server());
    let workload = chatty.workload;
    let query = wording.query_handle_of(q).leading_words();
    let runs = runs_of(Some(workload), q);
    let tense = if chatty.past { "past" } else { "present" };
    let share = t!(
        "check.chatty_query.share",
        share = format::percent(chatty.impact.share),
        time = t!(
            "queries.time_noun",
            of = if workload.kind() == Some(WorkloadKind::SlowLog) { "slow_log" } else { "database" }
        )
    );
    let exec = format::percent(chatty.exec_share);
    let scans = chatty.scans.map(|s| s.phrase());
    let basis = totals_basis(workload, q).filter(|_| chatty.rows_counted_over);
    // "1 row", "1.6 rows", with what they are counted over where that isn't the runs' own basis.
    let rows_said = |rows: f64, one: bool| match (&basis, one) {
        (None, true) => t!("check.chatty_query.rows.one", count = format::count(rows)),
        (None, false) => t!("check.chatty_query.rows.many", count = format::count(rows)),
        (Some(basis), true) => t!("check.chatty_query.rows.one_counted", count = format::count(rows), basis = basis),
        (Some(basis), false) => t!("check.chatty_query.rows.many_counted", count = format::count(rows), basis = basis),
    };
    // Its runs' share of all, then what each run does.
    let runs_share = |key: Verb, rows: Option<String>| -> String {
        let rows = rows.unwrap_or_default();
        match (key, &scans) {
            (Verb::FindsNothingReturns, None) => {
                t!("check.chatty_query.summary.share.poll_returns", tense = tense, share = &exec, rows = rows)
            }
            (Verb::FindsNothingReturns, Some(over)) => t!(
                "check.chatty_query.summary.share.poll_returns_over",
                tense = tense,
                share = &exec,
                over = over,
                rows = rows
            ),
            (Verb::FindsNothingChanges, None) => {
                t!("check.chatty_query.summary.share.poll_changes", tense = tense, share = &exec, rows = rows)
            }
            (Verb::FindsNothingChanges, Some(over)) => t!(
                "check.chatty_query.summary.share.poll_changes_over",
                tense = tense,
                share = &exec,
                over = over,
                rows = rows
            ),
            (Verb::Changes, None) => {
                t!("check.chatty_query.summary.share.changes", tense = tense, share = &exec, rows = rows)
            }
            (Verb::Changes, Some(over)) => t!(
                "check.chatty_query.summary.share.changes_over",
                tense = tense,
                share = &exec,
                over = over,
                rows = rows
            ),
            (Verb::Returns, None) => {
                t!("check.chatty_query.summary.share.returns", tense = tense, share = &exec, rows = rows)
            }
            (Verb::Returns, Some(over)) => t!(
                "check.chatty_query.summary.share.returns_over",
                tense = tense,
                share = &exec,
                over = over,
                rows = rows
            ),
            (Verb::Runs, None) => t!("check.chatty_query.summary.share.runs", tense = tense, share = &exec),
            (Verb::Runs, Some(over)) => {
                t!("check.chatty_query.summary.share.runs_over", tense = tense, share = &exec, over = over)
            }
        }
    };
    // On a source of running totals the counts keep every run from before the change: two scans show it.
    let fewer_runs = |between: String| match verify_between_scans(workload, &between) {
        Some(scans) => [t!("check.chatty_query.verify.ran", runs = &runs), scans].join(" "),
        None => t!("check.chatty_query.verify.ran_then", runs = &runs, between = between),
    };
    let rows = chatty.rows;
    let (title, summary, fix, verify, caveat) = match &chatty.shape {
        Shape::FindsNothing { writes } => (
            t!("check.chatty_query.title.finds_nothing", query = &query, tense = tense, runs = &runs),
            [
                runs_share(
                    if *writes { Verb::FindsNothingChanges } else { Verb::FindsNothingReturns },
                    Some(rows_said(rows, rows == 1.0)),
                ),
                t!("check.chatty_query.summary.finds_nothing", tense = tense, share = &share),
            ]
            .join(" "),
            t!("check.chatty_query.fix.finds_nothing"),
            fewer_runs(t!("check.chatty_query.between.finds_nothing")),
            t!("check.chatty_query.caveat.finds_nothing"),
        ),
        Shape::Write(write) => {
            let (summary, fix, verify, caveat) = match write {
                WriteKind::Counter { column, table, isolated } => (
                    [
                        runs_share(Verb::Runs, None),
                        t!("check.chatty_query.summary.counter", column = column, table = table),
                        match chatty.locks {
                            Some(locks @ RecordedLocks { total: LockTotal::Observed(_), .. }) => [
                                t!("check.chatty_query.summary.counter_total", share = &share),
                                render_locks(server_name, locks, q.total_time_ms, history.chatty_locks_key),
                            ]
                            .join(" "),
                            Some(locks) => t!(
                                "check.chatty_query.summary.counter_locks",
                                share = &share,
                                locks = render_locks(server_name, locks, q.total_time_ms, history.chatty_locks_key)
                            ),
                            None => t!("check.chatty_query.summary.counter_total", share = &share),
                        },
                    ]
                    .join(" "),
                    counter_fix(wording.server(), *isolated, profile),
                    fewer_runs(t!("check.chatty_query.between.counter")),
                    t!("check.chatty_query.caveat.counter"),
                ),
                WriteKind::Update => (
                    [
                        runs_share(Verb::Changes, Some(rows_said(rows, rows <= 1.0))),
                        t!("check.chatty_query.summary.update", share = &share),
                    ]
                    .join(" "),
                    t!("check.chatty_query.fix.update", keys = profile.many_keys_phrase("UPDATE")),
                    fewer_runs(t!("check.chatty_query.between.fewer")),
                    t!("check.chatty_query.caveat.update"),
                ),
                WriteKind::Delete => (
                    [
                        runs_share(Verb::Changes, Some(rows_said(rows, rows <= 1.0))),
                        t!("check.chatty_query.summary.delete", share = &share),
                    ]
                    .join(" "),
                    t!("check.chatty_query.fix.delete", keys = profile.many_keys_phrase("DELETE")),
                    fewer_runs(t!("check.chatty_query.between.fewer")),
                    t!("check.chatty_query.caveat.delete"),
                ),
                WriteKind::Insert => (
                    [
                        runs_share(Verb::Changes, Some(rows_said(rows, rows <= 1.0))),
                        t!("check.chatty_query.summary.insert", share = &share),
                    ]
                    .join(" "),
                    t!("check.chatty_query.fix.insert", bulk = profile.bulk_insert_phrase()),
                    fewer_runs(t!("check.chatty_query.between.fewer")),
                    t!("check.chatty_query.caveat.insert"),
                ),
            };
            // "One row" only where a run changes exactly one: 1.6 rows a run is said as it is.
            let title = if rows == 1.0 {
                t!("check.chatty_query.title.one_row", query = &query, tense = tense, runs = &runs)
            } else {
                t!(
                    "check.chatty_query.title.rows",
                    query = &query,
                    tense = tense,
                    runs = &runs,
                    rows = if rows <= 1.0 {
                        t!("check.chatty_query.rows.one", count = format::count(rows))
                    } else {
                        t!("check.chatty_query.rows.many", count = format::count(rows))
                    }
                )
            };
            (title, summary, fix, verify, caveat)
        }
        // A read in a loop asks for one key a call, whatever the rows each key finds (1.6 a run is still one lookup).
        Shape::Read => (
            t!("check.chatty_query.title.read", query = &query, tense = tense, runs = &runs),
            [
                runs_share(Verb::Returns, Some(rows_said(rows, rows <= 1.0))),
                t!("check.chatty_query.summary.read", tense = tense, share = &share),
            ]
            .join(" "),
            t!("check.chatty_query.fix.read"),
            fewer_runs(t!("check.chatty_query.between.read")),
            t!("check.chatty_query.caveat.read"),
        ),
    };
    let labels = measures(chatty).into_iter().map(|measurement| measurement.label(workload)).collect();
    Words {
        title,
        summary,
        fix: Some(Fix { summary: fix, sql: None, cost: None }),
        verify: vec![verify],
        caveats: vec![caveat],
        impact_label: t!("check.chatty_query.impact", share = &exec),
        metric_labels: labels,
        ..Default::default()
    }
}

fn verify_between_scans(workload: &Workload, between: &str) -> Option<String> {
    (!workload.is_windowed()).then(|| {
        let query = t!("queries.verify.this_query");
        [
            t!("queries.verify.running_totals", source = workload.source_name(), queries = query),
            t!(
                "queries.verify.what_changed",
                command = crate::indexes::wording::WHAT_CHANGED_COMMAND,
                between = between
            ),
            t!("queries.verify.rewritten"),
        ]
        .join(" ")
    })
}

/// What the first sentence of a summary says each run does, beside its share of the runs.
#[derive(Clone, Copy)]
enum Verb {
    /// Most runs find nothing: what a run returns, or changes, on average.
    FindsNothingReturns,
    FindsNothingChanges,
    /// About how many rows each run changes, or returns.
    Changes,
    Returns,
    /// Only its share (a counter, whose runs are said after).
    Runs,
}

pub(crate) fn returned_increment(text: &str, grammar: &GrammarProfile) -> Option<culprit_model::sql::ReturnedUpdate> {
    culprit_model::sql::returned_update_for_grammar(text, grammar).filter(|update| update.increments)
}

fn write_kind(text: &str, grammar: &GrammarProfile) -> WriteKind {
    match culprit_check_kit::statement_handle::first_verb(text, grammar).map(|(_, verb)| verb) {
        Some("update") => match returned_increment(text, grammar) {
            Some(update) => WriteKind::Counter {
                isolated: update.isolated,
                column: update.column.as_str().to_owned(),
                table: update.target.relation.as_str().to_owned(),
            },
            None => WriteKind::Update,
        },
        Some("delete") => WriteKind::Delete,
        _ => WriteKind::Insert,
    }
}

/// What a single-row write does, as its text says: the fix for each is different.
enum WriteKind {
    /// `UPDATE … SET n = n + 1` returning the new value (`OUTPUT INSERTED.n`, `RETURNING n`, MySQL's
    /// `LAST_INSERT_ID(n + 1)`): a counter handed out one number at a time.
    Counter {
        column: String,
        table: String,
        isolated: bool,
    },
    Update,
    Delete,
    /// INSERT, MERGE, REPLACE, and anything else that writes.
    Insert,
}

fn render_locks(
    server_name: &str,
    locks: RecordedLocks,
    total_ms: f64,
    interval_locks_key: Option<CatalogKey<'static>>,
) -> String {
    let total = format::duration(total_ms);
    let waits = format::duration(locks.total.milliseconds());
    match (locks.total, locks.source, interval_locks_key) {
        (LockTotal::Observed(_), _, _) => t!("check.chatty_query.locks.observed", waits = waits),
        (LockTotal::Measured(_), WaitSource::IntervalHistory(_), Some(key)) => {
            culprit_model::i18n::t(key, &[("waits", waits.into()), ("total", total.into())])
        }
        (LockTotal::Measured(_), WaitSource::IntervalHistory(_), None)
        | (LockTotal::Measured(_), WaitSource::Engine, _) => {
            t!("check.chatty_query.locks.counted", server = server_name, waits = waits, total = total)
        }
    }
}

pub fn counter_fix(server: &ServerInfo, isolated: bool, profile: &Profile) -> String {
    if !isolated {
        return t!("check.chatty_query.fix.counter_compound");
    }
    let Ok(policy) = profile.server_policy(server) else {
        return String::new();
    };
    match profile.sequence_allocation_advice(policy) {
        SequenceAllocationAdvice::BatchInserts(batch) => batch,
        SequenceAllocationAdvice::CounterSequence(sequence) => {
            t!("check.chatty_query.fix.counter", sequence = sequence)
        }
    }
}

#[cfg(test)]
mod tests;
