//! Evaluate full-table read pressure from admitted portable catalog and statement measurements.
use culprit_check_kit::evidence::requirements::{Requirement, TableMeasure};
use culprit_check_kit::first_few;
use std::sync::LazyLock;

use super::*;
use culprit_check_kit::Tense;
use culprit_check_kit::index_findings::write_cost::IndexWriteCost;
use culprit_check_kit::statement_handle::{TableAccess, TableTarget, first_verb};
use culprit_model::catalog::TableStat;
use culprit_model::finding::{AdviceDisposition, ElapsedTimeExplanation, FindingRole, QueryRef, WorkloadDependency};
use culprit_model::plan::INDEX_KEEPS_AT_MOST;
use culprit_model::workload::QueryStat;
use culprit_model::{GrammarProfile, ReadUnit, format};
use filter_groups::PreparedScans;
use wording::BetweenScans;

use culprit_check_kit::workload_finding::{QueryImpact, severity_for_impact};

#[derive(Clone, Copy)]
struct QueryTouch<'a> {
    query: &'a QueryStat,
    access: TableAccess,
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::ScanHeavy,
        Category::Indexes,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Tables(TableMeasure::Scans)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.scan_heavy.info.title"),
            description: culprit_model::t!("check.scan_heavy.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.capabilities = &[Capability::TableStats];
    declaration.refine_role = Some(FindingRole::ScanHeavy);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
});

pub struct ScanHeavyCheck<'a> {
    scans: &'a PreparedScans<'a>,
}

impl<'a> ScanHeavyCheck<'a> {
    pub fn bind(scans: &'a PreparedScans<'a>) -> Self {
        Self { scans }
    }
}

impl<'a> Diagnosis for ScanHeavyCheck<'a> {
    type Case<'s> = IndexCase<ScanHeavy<'a>>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let profile = self.scans.catalog().require_scan(scan)?;
        Ok(scan_heavy_tables(self.scans, profile).into_iter().map(decide).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        case.verdict
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        case.words(|value| word_scan_heavy(value, wording))
    }
}
impl<'a> culprit_check_kit::Check for ScanHeavyCheck<'a> {
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }
    fn run(&self, scan: &Scan<'_>) -> Result<culprit_check_kit::Findings> {
        culprit_check_kit::run_diagnosis(self, scan)
    }
}
/// Full-table reads and rows read without an index since the counters started, and the days that covers. A full read
/// is the table's rows read once: PostgreSQL's `seq_scan` counts a scan once for every process that runs it (each
/// parallel worker and the leader) and again on every rescan, and counts a scan a LIMIT stopped early as a whole one,
/// so the rows it read, divided by the table's rows, is the count to say when it is lower.
pub fn full_scans_measured(
    rows: Option<f64>,
    scans: Option<f64>,
    scanned: Option<f64>,
    days: Option<f64>,
) -> Option<(f64, f64, f64)> {
    let days = days?;
    let rows = rows.filter(|r| *r >= 50_000.0)?;
    let scanned = scanned?;
    let full_reads = (scanned / rows).round();
    let scans = scans.map_or(full_reads, |n| n.min(full_reads));
    Some((scans, scanned, days))
}

/// The captured statements that read a table in full: their plan scans it, or, without a plan, they read or change rows
/// of it (SELECT, UPDATE, DELETE, MERGE) and name it. A statement that seeks the table through an index, or only
/// inserts into it, isn't behind its full reads, so its time isn't theirs. The check sets apart those with no WHERE
/// ([`reads_every_row`]), which read every row on purpose, and lists the rest; the index advisor lists what it lists.
fn reading_in_full(touch: &QueryTouch<'_>, grammar: &GrammarProfile) -> bool {
    match touch.access {
        TableAccess::PlanScan => true,
        TableAccess::OtherPlanStep => false,
        TableAccess::Statement => first_verb(&touch.query.text, grammar)
            .is_some_and(|(_, verb)| matches!(verb, "select" | "update" | "delete" | "merge")),
    }
}

/// What a statement's runs say about reading a table of `table_rows` rows in full, where the engine counts the rows
/// each statement examined (MySQL and MariaDB): under a tenth of the table a run, it reaches the rows through an index
/// (`Some(false)`); half of it or more a run, from a statement that names no other table, it reads it in full
/// (`Some(true)`). `None` where the counts can't say: another engine, no count, a join (its rows examined are every
/// table's), or anything in between.
fn examined_reads_whole(profile: &culprit_model::Profile, touch: QueryTouch<'_>, table_rows: f64) -> Option<bool> {
    if profile.statement_metrics().reads != ReadUnit::RowsExamined || table_rows <= 0.0 {
        return None;
    }
    let examined = touch.query.reads_per_execution()?;
    if examined < table_rows * 0.1 {
        return Some(false);
    }
    let names_one_table = |text| culprit_model::sql::tables_in_for_grammar(text, profile.grammar()).len() == 1;
    (examined >= table_rows * 0.5 && touch.query.whole_text().is_some_and(names_one_table)).then_some(true)
}

/// The sentence for statements with no WHERE that read the table in full: on purpose, and nothing an index on a
/// filter changes. They aren't listed with the finding (its fix is about filters), so it names them.
fn on_purpose(whole: &[&QueryStat], wording: &Wording<'_>) -> Option<String> {
    let ids: Vec<String> = whole.iter().map(|q| q.id.clone()).collect();
    match whole {
        [] => None,
        [one] => {
            let handle = wording.query_handle_of(one).leading_words();
            Some(t!("check.scan_heavy.summary.whole_one", handle = handle, query = &ids[0]))
        }
        many => Some(t!(
            "check.scan_heavy.summary.whole_many",
            count = format::digits(many.len().to_string()),
            ids = format::list(&ids)
        )),
    }
}

/// A large table read in full over and over, and what its finding concludes.
pub struct ScanHeavy<'s> {
    period: CounterPeriod,
    between_scans: BetweenScans,
    write_cost: Option<IndexWriteCost>,
    generic_plans: bool,
    table: &'s TableStat,
    /// Full reads, and rows read without an index, since the counters started, over these days.
    full_reads: f64,
    rows_read: f64,
    days: f64,
    /// Said a day (over 20 hours of counters), otherwise as counted.
    measured: bool,
    /// The statements listed with it all stopped running: told in the past.
    stopped: bool,
    /// The captured statements shown reading it in full, and how they show it.
    proven: Vec<QueryTouch<'s>>,
    shown: Option<Shown>,
    /// Statements without a captured plan that may read it in full.
    unplanned: Vec<QueryTouch<'s>>,
    /// Statements with no WHERE: they read it in full on purpose.
    whole: Vec<&'s QueryStat>,
    /// Some captured statement names it (and reaches it through an index).
    named: bool,
    /// The scan could read every statement. Otherwise one that it didn't see can be behind the full reads.
    saw_all: bool,
    /// The share of database time of the statements behind the full reads, where it comes to something.
    impact: Option<QueryImpact>,
    severity: Severity,
    /// Its score without such a share.
    score: f64,
    confidence: Confidence,
}

/// How the captured statements show they read a table in full.
enum Shown {
    /// One plan scans it.
    Plan,
    /// Their plans scan it.
    Plans,
    /// One statement examines about the whole table a run: these rows.
    Rows(f64),
    /// Each examines half its rows or more a run.
    ManyRows,
    /// By their plans, or by the rows they examine.
    Both,
}

/// Rows read without an index a day. The demo servers took 0.2 to 1.2 seconds for a million of them, so this many are 20
/// seconds to 2 minutes of work a day, and fewer rarely deserve an index. Tables with a planted problem were read at 7 to
/// 260 times this rate, and a price list that took 0.1% of the database's time at less than a tenth of it.
const MANY_ROWS: f64 = 100_000_000.0;

/// Between this and [`MANY_ROWS`], a table counts only if the statements shown to read it take at least a minute a day.
const FEW_ROWS: f64 = 5_000_000.0;

fn scan_heavy_tables<'s>(selected: &PreparedScans<'s>, profile: &culprit_model::Profile) -> Vec<ScanHeavy<'s>> {
    let catalog = selected.catalog();
    let base = catalog.base;
    let mut out = Vec::new();
    // A statement that reads every partition reads each one in full: judged per partition it would be one finding per
    // partition for one cause.
    for t in base.fields().tables.iter().filter(|t| t.partition_of.is_none()) {
        let reading = catalog.reading.of_table(Some(t), base.fields().taken_at.as_str());
        let Some((scans_total, read_total, days)) =
            full_scans_measured(t.rows, t.seq_scans, t.seq_rows_read, reading.days)
        else {
            continue;
        };
        // Judged per day; said per day only over 20 hours of counters, otherwise as counted.
        let (scans, rows_read) = (scans_total / days, read_total / days);
        let measured = reading.say_per_day;
        if scans < 50.0 || rows_read < FEW_ROWS {
            continue;
        }
        // A captured plan already names the filter and the index to add: the filtered-scan finding says it better.
        if selected.covers_table(&t.schema, &t.name) {
            continue;
        }
        let target = TableTarget::from_catalog(
            &base.fields().server.database,
            &t.schema,
            &t.name,
            base.fields().tables.iter().map(|table| (table.schema.as_str(), table.name.as_str())),
        );
        let grammar = profile.grammar();
        let mut touching = selected
            .full_scan_queries()
            .filter_map(|query| {
                let access = target.access(&query.text, query.plan.as_ref(), grammar)?;
                Some(QueryTouch { query, access })
            })
            .peekable();
        let named = touching.peek().is_some();
        let (scanning, unfiltered): (Vec<_>, Vec<_>) = touching
            .filter(|touch| reading_in_full(touch, grammar))
            .partition(|touch| culprit_model::sql::code_for_grammar(&touch.query.text, grammar).has("where"));
        let whole: Vec<_> = unfiltered.into_iter().filter(|touch| touch.query.whole_text().is_some()).collect();
        let table_rows = t.rows.unwrap_or(0.0);
        let (by_plan, rest): (Vec<_>, Vec<_>) =
            scanning.iter().copied().partition(|touch| touch.access == TableAccess::PlanScan);
        let mut by_rows = Vec::new();
        let mut unplanned = Vec::new();
        for touch in rest {
            match examined_reads_whole(profile, touch, table_rows) {
                Some(true) => by_rows.push(touch),
                None => unplanned.push(touch),
                Some(false) => {}
            }
        }
        let proven: Vec<_> = by_plan.iter().chain(&by_rows).copied().collect();
        // How the proven ones show it: their plans, the rows they examine, or both.
        let shown = (!proven.is_empty()).then(|| match (by_plan.is_empty(), by_rows.as_slice()) {
            (false, []) if proven.len() == 1 => Shown::Plan,
            (false, []) => Shown::Plans,
            (true, [touch]) => Shown::Rows(touch.query.reads_per_execution().unwrap_or(0.0)),
            (true, _) => Shown::ManyRows,
            (false, _) => Shown::Both,
        });
        // Statements with no WHERE are behind full reads too, but on purpose. When the query history has nothing else
        // that reads it in full and their plans read it whole as often as it was read in full, the reads are theirs, and
        // no index on a filter has anything to remove.
        let whole_runs: f64 = whole
            .iter()
            .filter(|touch| touch.access == TableAccess::PlanScan)
            .map(|touch| touch.query.executions)
            .sum();
        if scanning.is_empty() && !whole.is_empty() && whole_runs >= scans_total {
            continue;
        }
        // Read in full by statements that all stopped running: told in the past, as the finding then is.
        let listed = first_few(5, proven.iter().chain(&unplanned).map(|touch| touch.query));
        // Only the statements whose plans read it in full are behind the scans, and their time is the cost.
        let queries: Vec<_> = proven.iter().map(|touch| touch.query).collect();
        let workload = base.fields().workload.as_ref();
        let impact = catalog.impact(&queries).filter(|i| i.share >= 0.005);
        let severity = match &impact {
            // Their share and the amount it comes to, on one basis (Culprit's scans where they measured them).
            Some(i) => severity_for_impact(workload, &queries, i),
            // Rows alone don't say how much of the database's time they take.
            None => Severity::Low,
        };
        if rows_read < MANY_ROWS && severity < Severity::Medium {
            continue;
        }
        out.push(ScanHeavy {
            period: reading.period,
            between_scans: BetweenScans::new(
                base.fields().workload.as_ref().filter(|work| !work.is_windowed()).map(|work| work.source_message()),
            ),
            write_cost: catalog.write_cost(&t.schema, &t.name),
            generic_plans: profile.plans_may_be_generic(),
            table: t,
            full_reads: scans_total,
            rows_read: read_total,
            days,
            measured,
            stopped: workload.is_some_and(|w| culprit_check_kit::evidence::all_stopped(w, &listed, catalog.complete)),
            confidence: if proven.is_empty() { Confidence::Low } else { Confidence::Medium },
            shown,
            proven,
            unplanned,
            whole: whole.into_iter().map(|touch| touch.query).collect(),
            named,
            saw_all: catalog.complete,
            impact,
            severity,
            score: severity_score(severity) + (rows_read.log10() - 6.0).max(0.0) * 3.0,
        });
    }
    out
}

fn decide<'s>(s: ScanHeavy<'s>) -> Decision<IndexCase<ScanHeavy<'s>>> {
    let t = s.table;
    let table_name = t.qualified();
    let (scans, rows_read) = (s.full_reads / s.days, s.rows_read / s.days);
    let mut decision = IndexDecision::new(&table_name, subject(SubjectKind::Table, &table_name));
    decision.facts.catalog_refs = vec![t.into()];
    decision.facts.focuses_plan_view = true;
    decision.facts.workload_dependency = Some(WorkloadDependency::CurrentStatements);
    decision.severity = s.severity;
    decision.confidence = s.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(s.score);
    if let Some(impact) = &s.impact {
        decision.set_query_impact(impact.share, impact.per_day_ms);
    }
    decision.rate_basis = counter_rate_basis(s.measured, s.days);
    decision.tense = if s.stopped { Tense::Historical } else { Tense::Current };
    let references = s.proven.iter().chain(&s.unplanned).map(|touch| QueryRef {
        id: touch.query.id.clone(),
        plan_node: None,
        note: None,
    });
    decision.evidence.queries = first_few(5, references);
    if s.measured {
        decision.metrics.push(IndexMetric::said(
            key!("check.scan_heavy.metric.full_reads_per_day"),
            scans,
            Unit::Count,
        ));
        decision.metrics.push(IndexMetric::said(
            key!("check.scan_heavy.metric.rows_read_per_day"),
            rows_read,
            Unit::Rows,
        ));
    } else {
        decision.metrics.push(IndexMetric::said(key!("check.scan_heavy.metric.full_reads"), s.full_reads, Unit::Count));
        decision.metrics.push(IndexMetric::said(key!("check.scan_heavy.metric.rows_read"), s.rows_read, Unit::Rows));
    }
    if let Some(rows) = t.rows {
        decision.metrics.push(IndexMetric::said(key!("common.metric.rows_in_table"), rows, Unit::Rows));
    }
    decision.facts.advice.disposition = AdviceDisposition::GatherRuntimeEvidence;
    decision.facts.advice.running_totals_explained = true;
    decision.finish(s)
}

fn word_scan_heavy(s: &ScanHeavy<'_>, wording: &Wording<'_>) -> Words {
    let t = s.table;
    let table_name = t.qualified();
    let rows_read = s.rows_read / s.days;
    let mut words = Words::default();
    let how_often = s.period.how_many(s.full_reads, s.days, key!("common.noun.time"), s.measured);
    let tense = if s.stopped { "past" } else { "present" };
    words.title = if s.measured {
        t!(
            "check.scan_heavy.title.per_day",
            table = &t.name,
            tense = tense,
            how_many = &how_often,
            rows_read = format::count(rows_read)
        )
    } else {
        t!(
            "check.scan_heavy.title.counted",
            table = &t.name,
            tense = tense,
            how_many = &how_often,
            rows_read = format::count(s.rows_read)
        )
    };
    let read = if s.measured {
        t!(
            "check.scan_heavy.summary.read_per_day",
            table = &table_name,
            rows = format::count(t.rows.unwrap_or(0.0)),
            how_many = &how_often,
            since = s.period.say(),
            rows_read = format::count(rows_read)
        )
    } else {
        t!(
            "check.scan_heavy.summary.read",
            table = &table_name,
            rows = format::count(t.rows.unwrap_or(0.0)),
            how_many = &how_often,
            rows_read = format::count(s.rows_read)
        )
    };
    let mut summary = vec![read];
    let on_purpose = on_purpose(&s.whole, wording);
    if let Some(shown) = &s.shown {
        let shown = match shown {
            Shown::Plan => t!("check.scan_heavy.shown.plan"),
            Shown::Plans => t!("check.scan_heavy.shown.plans"),
            Shown::Rows(rows) => t!("check.scan_heavy.shown.rows", rows = format::count(*rows)),
            Shown::ManyRows => t!("check.scan_heavy.shown.many_rows"),
            Shown::Both => t!("check.scan_heavy.shown.both"),
        };
        let proven = s.proven.len();
        summary.push(if s.unplanned.is_empty() {
            t!("check.scan_heavy.summary.proven", proven = proven, shown = shown)
        } else {
            t!(
                "check.scan_heavy.summary.proven_and_unplanned",
                proven = proven,
                shown = shown,
                unplanned = s.unplanned.len()
            )
        });
        summary.extend(on_purpose);
    } else if !s.unplanned.is_empty() {
        summary.push(t!("check.scan_heavy.summary.unplanned", unplanned = s.unplanned.len()));
        summary.extend(on_purpose);
    } else if let Some(on_purpose) = on_purpose {
        summary.push(on_purpose);
        summary.push(if s.saw_all {
            t!("check.scan_heavy.summary.rest_elsewhere")
        } else {
            t!("check.scan_heavy.summary.rest_unread")
        });
    } else if !s.saw_all {
        summary.push(t!("check.scan_heavy.summary.unread"));
    } else if s.named {
        summary.push(t!("check.scan_heavy.summary.through_index"));
    } else {
        summary.push(t!("check.scan_heavy.summary.unnamed"));
    }
    words.summary = summary.join(" ");
    if let Some(impact) = &s.impact {
        words.impact_label = format::database_time_share(impact.share);
        words.impact_label_key = key!("support.impact.share").into();
    } else {
        set_label(
            &mut words,
            if s.measured {
                t!("check.scan_heavy.impact.rows_per_day", rows = format::count(rows_read))
            } else {
                t!("check.scan_heavy.impact.rows", rows = format::count(s.rows_read))
            },
        );
    }
    let generic = if s.generic_plans { "yes" } else { "no" };
    let has_queries = !(s.proven.is_empty() && s.unplanned.is_empty());
    let explain = if !has_queries {
        t!("check.scan_heavy.fix.unlisted", generic = generic)
    } else {
        t!("check.scan_heavy.fix.listed", generic = generic)
    };
    words.fix = Some(Fix {
        summary: [explain, t!("check.scan_heavy.fix.measure", share = format::percent(INDEX_KEEPS_AT_MOST))].join(" "),
        sql: None,
        // No SQL creates an index here: the cost line names the one the reader would add.
        cost: s.write_cost.as_ref().map(|cost| cost.word(&t!("check.scan_heavy.fix_cost_index"))),
    });
    // The counters keep totals since they started, so a day moves a rate over weeks by a hair: what shows the
    // change is what they grow by between two scans.
    words.verify = vec![match t.index_scans {
        Some(n) => t!(
            "check.scan_heavy.verify.counters_with_index_scans",
            table = &t.name,
            full_reads = format::count(s.full_reads),
            index_scans = format::count(n)
        ),
        None => t!("check.scan_heavy.verify.counters", table = &t.name, full_reads = format::count(s.full_reads)),
    }];
    if has_queries {
        let n = (s.proven.len() + s.unplanned.len()).min(5);
        let verify = s
            .between_scans
            .verify(&t!("check.scan_heavy.verify.queries", n = n), &t!("check.scan_heavy.verify.cheaper", n = n))
            .unwrap_or_else(|| t!("check.scan_heavy.verify.rescan", n = n));
        words.verify.push(t!("check.scan_heavy.verify.either_fix", verify = verify));
    }
    words.caveats.push(t!("check.scan_heavy.caveat.counters"));
    words
}

#[cfg(test)]
mod tests;
