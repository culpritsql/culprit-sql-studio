//! Evaluate full-table read pressure from admitted portable catalog and statement measurements.
use super::*;
use culprit_check_kit::Tense;
use culprit_check_kit::statement_handle::Handle;
use culprit_model::ReadUnit;
use culprit_model::catalog::TableStat;
use culprit_model::finding::{AdviceDisposition, ElapsedTimeExplanation, FindingRole, QueryRef, WorkloadDependency};
use culprit_model::plan::{INDEX_KEEPS_AT_MOST, NodeKind, PortablePlan};
use culprit_model::workload::QueryStat;
use wording::{BetweenScans, IndexWriteCost};

#[derive(Clone, Copy)]
pub struct QueryTouch<'a> {
    pub query: &'a QueryStat,
    pub plan: Option<&'a PortablePlan>,
    pub has_where: bool,
    pub single_table: bool,
}

pub struct QueryImpact {
    pub share: f64,
    pub per_day_ms: Option<f64>,
    pub severity: Severity,
}

/// Only normalized statement and cost observations cross the host boundary.
pub trait Measurements<'a>: Send + Sync {
    fn touching(&self, table: &TableStat) -> Vec<QueryTouch<'a>>;
    fn filtered_scan_covers(&self, table: &TableStat) -> bool;
    fn impact(&self, queries: &[&QueryStat]) -> Option<QueryImpact>;
    fn all_stopped(&self, queries: &[&QueryStat]) -> bool;
    fn handle(&self, query: &QueryStat) -> Handle;
    fn write_cost(&self, table: &TableStat) -> Option<IndexWriteCost>;
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterReading {
    pub period: CounterPeriod,
    pub days: Option<f64>,
    pub say_per_day: bool,
}

pub struct ScanHeavyCheck<'a, M> {
    base: &'a SnapshotBase,
    reading: Contributed<CounterReading>,
    measures: M,
    declaration: CheckDecl,
}

impl<'a, M: Measurements<'a>> ScanHeavyCheck<'a, M> {
    pub fn bind(
        base: &'a SnapshotBase,
        reading: Contributed<CounterReading>,
        measures: M,
        id: culprit_model::CheckId,
    ) -> Self {
        Self { base, reading, measures, declaration: declaration(id) }
    }
}

impl<'a, M: Measurements<'a>> Diagnosis for ScanHeavyCheck<'a, M> {
    type Case<'s> = IndexCase<ScanHeavy<'a>>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        if !std::ptr::eq(scan.base(), self.base) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let reading = *scan.contribution(&self.reading)?;
        Ok(scan_heavy_tables(self.base, scan.engine().spec(), reading, &self.measures)
            .into_iter()
            .map(decide)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        case.verdict
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        case.words(|value| word_scan_heavy(value, &self.measures))
    }
}
impl<'a, M: Measurements<'a>> culprit_check_kit::Check for ScanHeavyCheck<'a, M> {
    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }
    fn run(&self, scan: &Scan<'_>) -> Result<Vec<culprit_check_kit::Finding>> {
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
fn reading_in_full(q: &QueryStat, plan: Option<&PortablePlan>, schema: &str, table: &str) -> bool {
    let qualified = format!("{schema}.{table}").to_ascii_lowercase();
    let names_table = |object: &str| {
        let o = object.to_ascii_lowercase().replace(['[', ']', '"', '`'], "");
        o == qualified || o.ends_with(&format!(".{qualified}")) || o == table.to_ascii_lowercase()
    };
    match plan {
        Some(plan) => {
            plan.nodes().iter().any(|n| n.kind == NodeKind::Scan && n.object.as_deref().is_some_and(names_table))
        }
        None => {
            let verb = q.text.trim_start_matches(|c: char| c.is_whitespace() || c == '(').to_ascii_lowercase();
            ["select", "with", "update", "delete", "merge"].iter().any(|v| verb.starts_with(v))
        }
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
    (examined >= table_rows * 0.5 && touch.single_table).then_some(true)
}

/// The sentence for statements with no WHERE that read the table in full: on purpose, and nothing an index on a
/// filter changes. They aren't listed with the finding (its fix is about filters), so it names them.
fn on_purpose<'a>(whole: &[&QueryStat], measures: &dyn Measurements<'a>) -> Option<String> {
    let ids: Vec<String> = whole.iter().map(|q| q.id.clone()).collect();
    match whole {
        [] => None,
        [one] => {
            let handle = measures.handle(one).words();
            let mut chars = handle.chars();
            let handle =
                chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default();
            Some(t!("check.scan_heavy.summary.whole_one", handle = handle, id = &ids[0]))
        }
        many => {
            Some(t!("check.scan_heavy.summary.whole_many", count = many.len().to_string(), ids = format::list(&ids)))
        }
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
    proven: Vec<&'s QueryStat>,
    shown: Option<Shown>,
    /// Statements without a captured plan that may read it in full.
    unplanned: Vec<&'s QueryStat>,
    /// Statements with no WHERE: they read it in full on purpose.
    whole: Vec<&'s QueryStat>,
    /// Some captured statement names it (and reaches it through an index).
    named: bool,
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

fn scan_heavy_tables<'s>(
    base: &'s SnapshotBase,
    profile: &culprit_model::Profile,
    reading: CounterReading,
    measures: &dyn Measurements<'s>,
) -> Vec<ScanHeavy<'s>> {
    let mut out = Vec::new();
    // A statement that reads every partition reads each one in full: judged per partition it would be one finding per
    // partition for one cause.
    for t in base.fields().tables.iter().filter(|t| t.partition_of.is_none()) {
        let Some((scans_total, read_total, days)) =
            full_scans_measured(t.rows, t.seq_scans, t.seq_rows_read, reading.days)
        else {
            continue;
        };
        // Judged per day; said per day only over 20 hours of counters, otherwise as counted.
        let (scans, rows_read) = (scans_total / days, read_total / days);
        let measured = reading.say_per_day;
        if scans < 50.0 || rows_read < 5_000_000.0 {
            continue;
        }
        // A captured plan already names the filter and the index to add: the filtered-scan finding says it better.
        if measures.filtered_scan_covers(t) {
            continue;
        }
        let touching = measures.touching(t);
        let (whole, scanning): (Vec<_>, Vec<_>) = touching
            .iter()
            .copied()
            .filter(|touch| reading_in_full(touch.query, touch.plan, &t.schema, &t.name))
            .partition(|touch| !touch.has_where);
        let table_rows = t.rows.unwrap_or(0.0);
        let (by_plan, rest): (Vec<_>, Vec<_>) = scanning.iter().copied().partition(|touch| touch.plan.is_some());
        let by_plan: Vec<_> = by_plan.into_iter().map(|touch| touch.query).collect();
        let mut by_rows = Vec::new();
        let mut unplanned = Vec::new();
        for touch in rest {
            match examined_reads_whole(profile, touch, table_rows) {
                Some(true) => by_rows.push(touch.query),
                None => unplanned.push(touch.query),
                Some(false) => {}
            }
        }
        let proven: Vec<&QueryStat> = by_plan.iter().chain(&by_rows).copied().collect();
        // How the proven ones show it: their plans, the rows they examine, or both.
        let shown = (!proven.is_empty()).then(|| match (by_plan.is_empty(), by_rows.as_slice()) {
            (false, []) if proven.len() == 1 => Shown::Plan,
            (false, []) => Shown::Plans,
            (true, [q]) => Shown::Rows(q.reads_per_execution().unwrap_or(0.0)),
            (true, _) => Shown::ManyRows,
            (false, _) => Shown::Both,
        });
        // Statements with no WHERE are behind full reads too, but on purpose. When the query history has nothing else
        // that reads it in full and their plans read it whole as often as it was read in full, the reads are theirs, and
        // no index on a filter has anything to remove.
        let whole_runs: f64 =
            whole.iter().filter(|touch| touch.plan.is_some()).map(|touch| touch.query.executions).sum();
        if scanning.is_empty() && !whole.is_empty() && whole_runs >= scans_total {
            continue;
        }
        // Read in full by statements that all stopped running: told in the past, as the finding then is.
        let listed: Vec<&QueryStat> = proven.iter().chain(&unplanned).copied().take(5).collect();
        // Only the statements whose plans read it in full are behind the scans, and their time is the cost.
        let impact = measures.impact(&proven).filter(|i| i.share >= 0.005);
        let severity = match &impact {
            // Their share and the amount it comes to, on one basis (Culprit's scans where they measured them).
            Some(i) => i.severity,
            None if rows_read >= 1e9 => Severity::Medium,
            None => Severity::Low,
        };
        out.push(ScanHeavy {
            period: reading.period,
            between_scans: BetweenScans::new(
                base.fields().workload.as_ref().filter(|work| !work.is_windowed()).map(|work| work.source_message()),
            ),
            write_cost: measures.write_cost(t),
            generic_plans: profile.plans_may_be_generic(),
            table: t,
            full_reads: scans_total,
            rows_read: read_total,
            days,
            measured,
            stopped: measures.all_stopped(&listed),
            confidence: if proven.is_empty() { Confidence::Low } else { Confidence::Medium },
            shown,
            proven,
            unplanned,
            whole: whole.into_iter().map(|touch| touch.query).collect(),
            named: !touching.is_empty(),
            impact,
            severity,
            score: severity_score(severity) + (rows_read.log10() - 6.0).max(0.0) * 3.0,
        });
    }
    out
}

pub fn declaration(id: culprit_model::CheckId) -> CheckDecl {
    let mut declaration = CheckDecl::new(id, Category::Indexes);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().scan_heavy);
    declaration.capabilities = &[Capability::TableStats];
    declaration.requires = &[culprit_check_kit::evidence::Requirement::Observed(has_table_scans)];
    declaration.refine_role = Some(FindingRole::ScanHeavy);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
}

fn decide<'s>(s: ScanHeavy<'s>) -> Decision<IndexCase<ScanHeavy<'s>>> {
    let t = s.table;
    let table_name = t.qualified();
    let (scans, rows_read) = (s.full_reads / s.days, s.rows_read / s.days);
    let mut decision = IndexDecision::new(&table_name, subject(SubjectKind::Table, &table_name));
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
    decision.evidence.queries = s
        .proven
        .iter()
        .chain(&s.unplanned)
        .take(5)
        .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
        .collect();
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

fn word_scan_heavy<'a>(s: &ScanHeavy<'_>, measures: &dyn Measurements<'a>) -> Words {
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
    let on_purpose = on_purpose(&s.whole, measures);
    if let Some(shown) = &s.shown {
        let shown = match shown {
            Shown::Plan => t!("check.scan_heavy.shown.plan"),
            Shown::Plans => t!("check.scan_heavy.shown.plans"),
            Shown::Rows(rows) => t!("check.scan_heavy.shown.rows", rows = format::count(*rows)),
            Shown::ManyRows => t!("check.scan_heavy.shown.many_rows"),
            Shown::Both => t!("check.scan_heavy.shown.both"),
        };
        let proven = s.proven.len().to_string();
        summary.push(if s.unplanned.is_empty() {
            t!("check.scan_heavy.summary.proven", proven = proven, shown = shown)
        } else {
            t!(
                "check.scan_heavy.summary.proven_and_unplanned",
                proven = proven,
                shown = shown,
                unplanned = s.unplanned.len().to_string()
            )
        });
        summary.extend(on_purpose);
    } else if !s.unplanned.is_empty() {
        summary.push(t!("check.scan_heavy.summary.unplanned", unplanned = s.unplanned.len().to_string()));
        summary.extend(on_purpose);
    } else if let Some(on_purpose) = on_purpose {
        summary.push(on_purpose);
        summary.push(t!("check.scan_heavy.summary.rest_elsewhere"));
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

fn has_table_scans(scan: &Scan<'_>) -> bool {
    let tables = &scan.base().fields().tables;
    !tables.is_empty() && tables.iter().all(|table| table.rows.is_some() && table.seq_rows_read.is_some())
}
