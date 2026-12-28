//! Diagnose broad rows using measured table bytes, table-linked statements and matching size history.

use std::sync::LazyLock;

use crate::refine::{MAX_REFINE_SQL_BYTES, RefineTable, admitted_query_plan};
use culprit_check_kit::first_few;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, Scan, SharedCheck,
    Verdict, Wording, Words, WorstCases,
    engine_policy::AnalysisPolicies,
    evidence::requirements::{Requirement, TableMeasure},
    statement_handle::{TableTarget, is_write_statement},
    table_advice::{NativeTableAdvice, TableAdvice},
    workload_finding::{number, query_impact, runs_of_all, share_words, workload_is_dated},
};
use culprit_model::waits::WaitStat;
use culprit_model::{
    CheckPlans, Fix, Profile, Result, SectionProvenance, ServerInfo, Severity, Unit, UtcInstant,
    catalog::{ColumnInfo, TableStat},
    finding::{
        Actionability, Category, Confidence, ElapsedTimeExplanation, FindingCause, FindingFacts, FindingLargeRows,
        QueryRef, Subject, SubjectKind,
    },
    format,
    i18n::CatalogKey,
    key,
    resources::SizeBaseline,
    t,
    time::RATE_MIN_HOURS,
    workload::{PER_DAY_MIN_HOURS, PlanVariant, QueryCosts, QueryStat, Workload},
};

const MB: f64 = 1024.0 * 1024.0;
const GB: f64 = 1024.0 * MB;

pub struct TableContext<'s, P = culprit_model::plan::PortablePlan, C = QueryCosts, V = PlanVariant, W = WaitStat> {
    pub profile: &'static Profile,
    pub server: &'s ServerInfo,
    pub columns: &'s [ColumnInfo],
    pub earlier: Option<&'s SizeBaseline>,
    pub taken_at: &'s str,
    pub workload: Option<&'s Workload<P, C, V, W>>,
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::LargeRows,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Tables(TableMeasure::RowSize)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.large_rows.info.title"),
            description: culprit_model::t!("check.large_rows.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
});

pub struct LargeRowsDiagnosis<'a> {
    origin: SectionProvenance,
    plans: CheckPlans<'a>,
    policies: &'a AnalysisPolicies,
}

impl<'a> LargeRowsDiagnosis<'a> {
    pub fn bind(origin: SectionProvenance, plans: CheckPlans<'a>, policies: &'a AnalysisPolicies) -> Self {
        Self { origin, plans, policies }
    }
}

pub enum Case<'s> {
    /// The table, and how its engine keeps large values in less room.
    Portable(LargeTable<'s>, Option<CatalogKey<'static>>),
    Native(&'static NativeTableAdvice, TableAdvice<'s>),
}

impl Diagnosis for LargeRowsDiagnosis<'_> {
    type Case<'s> = Case<'s>;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(5))
    }
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        scan.require_origin(&self.origin)?;
        let fields = scan.base().fields();
        let context = TableContext {
            profile: scan.engine().spec(),
            server: scan.server(),
            columns: &fields.columns,
            earlier: fields.sizes_before.as_ref(),
            taken_at: scan.taken_at().as_str(),
            workload: fields.workload.as_ref(),
        };
        let storage = scan.policy().and_then(|policy| policy.large_value_storage);
        let mut cases = Vec::new();
        for table in &fields.tables {
            let Some(values) = large_values(table).filter(|row| row.size >= LARGE_ROWS_TABLE_BYTES) else {
                continue;
            };
            let statements = linked_statements(scan, self.plans, table, &values);
            cases.push(decision(large_table(&context, table, values, statements), storage));
        }
        if let Some(native) = self.policies.large_value_advice(scan.engine()) {
            for table in fields.tables.iter().filter(|table| table.partition_of.is_none()) {
                let Some(rows) = table_rows(table) else {
                    continue;
                };
                if let Some(advice) = (native.decide)(table, rows, &fields.columns) {
                    cases.push(Decision {
                        subject_key: advice.subject_key.clone(),
                        subject: advice.subject.clone(),
                        evidence: advice.evidence.clone(),
                        facts: FindingFacts { catalog_refs: advice.catalog_refs(), ..Default::default() },
                        case: Case::Native(native, advice),
                        tense: Default::default(),
                        rate_basis: Default::default(),
                    });
                }
            }
        }
        cases.sort_by(|a, b| {
            culprit_check_kit::severity_score(self.verdict(&b.case).severity)
                .total_cmp(&culprit_check_kit::severity_score(self.verdict(&a.case).severity))
        });
        Ok(cases)
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        let (severity, actionability) = match case {
            Case::Portable(case, _) => (case.severity, Actionability::default()),
            Case::Native(_, _) => (Severity::Low, Actionability::OptionalImprovement),
        };
        Verdict { category: DECLARATION.category, severity, confidence: Confidence::High, actionability }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        match case {
            Case::Portable(case, storage) => words(case, *storage),
            Case::Native(native, case) => (native.word)(wording, case),
        }
    }
}

/// A table can warrant storage advice without a known page size. Attribution
/// to individual statements requires both page evidence and a table match.
fn linked_statements<'s>(
    scan: &Scan<'s>,
    plans: CheckPlans<'_>,
    table: &TableStat,
    values: &FindingLargeRows,
) -> Vec<&'s QueryStat> {
    let Some(page_bytes) = page_bytes(scan.engine().spec()) else { return Vec::new() };
    let in_row_pages = table.in_row_bytes.unwrap_or(values.size - values.large).max(0.0) / page_bytes;
    let target = TableTarget::from_catalog(
        &scan.server().database,
        &table.schema,
        &table.name,
        scan.base().fields().tables.iter().map(|row| (row.schema.as_str(), row.name.as_str())),
    );
    let mut found = Vec::new();
    for (_, query) in scan.application_queries() {
        if query.executions < 2.0 {
            continue;
        }
        let Some(reads) = query.logical_reads else {
            continue;
        };
        let per_run = reads / query.executions;
        let rows = query.rows.map(|rows| rows / query.executions).unwrap_or(1.0).max(1.0);
        if per_run >= WHOLE_ROW_PAGES
            && per_run / rows >= WHOLE_ROW_PAGES_PER_ROW
            && !(per_run >= in_row_pages * 0.5 && per_run <= in_row_pages * 1.2)
        {
            let plan = admitted_query_plan(query, Some(plans));
            if target.access(&query.text, plan, scan.engine().grammar()).is_some() {
                found.push(query);
            }
        }
    }
    found.sort_by(|a, b| b.logical_reads.unwrap_or(0.0).total_cmp(&a.logical_reads.unwrap_or(0.0)));
    first_few(5, found)
}

fn runs_at_least<P, C, V, W>(
    context: &TableContext<'_, P, C, V, W>,
    statements: &[&QueryStat<P, C, V, W>],
    per_day: f64,
) -> bool {
    let Some(w) = context.workload.filter(|w| workload_is_dated(w, context.server, context.profile)) else {
        return false;
    };
    let runs = statements.iter().map(|entry| entry.executions).sum::<f64>();
    let rate = statements.iter().map(|entry| w.rate_per_day_of(entry, entry.executions)).sum::<Option<f64>>();
    rate.is_some_and(|rate| rate >= per_day)
        || (w.measurement_hours().is_some_and(|hours| hours > 0.0 && hours <= 24.0) && runs >= per_day)
}

fn metrics<P, C, V, W, T>(case: &LargeTable<'_, P, C, V, W, T>) -> Vec<MetricEvidence> {
    let mut metrics = vec![
        number(key!("check.large_rows.metric.table_data"), case.size, Unit::Bytes),
        number(key!("common.metric.rows"), case.rows, Unit::Rows),
        number(key!("check.large_rows.metric.average_row"), case.size / case.rows, Unit::Bytes),
        number(key!("check.large_rows.metric.large_pages"), case.large / case.size, Unit::Ratio),
    ];
    if let Some(runs) = case.runs_a_day {
        metrics.push(number(key!("check.large_rows.metric.whole_row_a_day"), runs, Unit::Count));
    }
    if let Some(growth) =
        case.growth.as_ref().filter(|growth| growth.delta >= MB && growth.days >= PER_DAY_MIN_HOURS / 24.0)
    {
        metrics.push(number(key!("check.large_rows.metric.growth"), growth.delta / growth.days, Unit::Bytes));
    }
    metrics
}

fn decision<'s>(case: LargeTable<'s>, storage: Option<CatalogKey<'static>>) -> Decision<Case<'s>> {
    let subject_key = case.table.qualified();
    let subject = Subject { kind: SubjectKind::Table, name: subject_key.clone() };
    let statements = &case.statements;
    let impact = case.workload.and_then(|workload| query_impact(workload, statements));
    let evidence = Evidence {
        impact: ImpactEvidence {
            db_time_share: impact.as_ref().map(|impact| impact.share),
            time_ms_per_day: impact.and_then(|impact| impact.per_day_ms),
            ..Default::default()
        },
        metrics: metrics(&case),
        queries: statements
            .iter()
            .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
            .collect(),
        last_seen: statements
            .iter()
            .filter_map(|query| query.last_seen.as_deref())
            .max()
            .and_then(|at| UtcInstant::parse(at).ok()),
        ..Default::default()
    };
    let mut facts = FindingFacts {
        cause: Some(FindingCause::LargeRows),
        catalog_refs: vec![case.table.into()],
        large_rows: Some(FindingLargeRows { rows: case.rows, size: case.size, large: case.large }),
        ..Default::default()
    };
    facts.advice.running_totals_explained =
        !statements.is_empty() && case.workload.is_some_and(|workload| !workload.is_windowed());
    Decision {
        subject_key,
        subject,
        case: Case::Portable(case, storage),
        evidence,
        facts,
        tense: Default::default(),
        rate_basis: Default::default(),
    }
}

/// Restate the same evidence with the qualified list retained after refinement.
pub fn restate<'s, P, C, V, W, T: RefineTable>(
    context: &TableContext<'s, P, C, V, W>,
    table: &'s T,
    facts: FindingLargeRows,
    statements: Vec<&'s QueryStat<P, C, V, W>>,
) -> String {
    words(&large_table(context, table, facts, statements), None).summary
}

culprit_check_kit::diagnose!(LargeRowsDiagnosis<'_>);

/// A row this big on average is mostly a payload, not a record.
const LARGE_ROW_BYTES: f64 = 16.0 * 1024.0;
/// Below this the large values cost too little to be worth a finding.
const LARGE_ROWS_TABLE_BYTES: f64 = 256.0 * MB;
/// The share of a table's data in large-value pages that makes them, not the rows, its size.
const LARGE_VALUE_SHARE: f64 = 0.5;
/// Pages a statement reads a run, and for each row it returns or changes, that mean it pulls whole rows: 16 pages is
/// 128 KB a row, far more than any index or record needs.
const WHOLE_ROW_PAGES: f64 = 50.0;
const WHOLE_ROW_PAGES_PER_ROW: f64 = 16.0;
/// Whole-row reads this often a day cost more than the table's size alone.
const WHOLE_ROW_RUNS_PER_DAY: f64 = 1_000.0;
/// Growth that matters: a tenth of the table a day, and at least this much.
const FAST_GROWTH_SHARE: f64 = 0.1;
const FAST_GROWTH_BYTES: f64 = 100.0 * MB;
/// A table this big is costly to keep, back up and restore whatever reads it.
const BIG_TABLE_BYTES: f64 = 10.0 * GB;
pub(crate) fn page_bytes(profile: &Profile) -> Option<f64> {
    profile.page_size_kb().filter(|size| *size > 0).map(|size| f64::from(size) * 1024.0)
}

/// The row and log diagnoses share the same payload threshold. A large
/// statement can write a substantial log even against a small table.
pub(crate) fn large_values(table: &TableStat) -> Option<FindingLargeRows> {
    let rows = table_rows(table)?;
    let (size, large) = split_bytes(table)?;
    let versions = rows + table.dead_rows.unwrap_or(0.0).max(0.0);
    (size / versions >= LARGE_ROW_BYTES && large / size >= LARGE_VALUE_SHARE).then_some(FindingLargeRows {
        rows,
        size,
        large,
    })
}

/// A table's own data and the part of it in large-value pages: its in-row, large-value and row-overflow pages when the
/// engine splits them. `None` when it doesn't.
fn split_bytes(t: &TableStat) -> Option<(f64, f64)> {
    let large = t.lob_bytes? + t.overflow_bytes.unwrap_or(0.0);
    let total = match t.in_row_bytes {
        Some(in_row) => in_row + large,
        None => t.data_bytes?,
    };
    (total > 0.0).then_some((total, large))
}

/// The rows a table holds, as far as its size per row goes. PostgreSQL's live-row counter starts again from zero after
/// a statistics reset, a crash or a failover, while the planner's count (reltuples) doesn't: the larger of the two.
fn table_rows(t: &TableStat) -> Option<f64> {
    let planner = t.storage.as_ref().and_then(|s| s.planner_rows);
    match (t.rows, planner) {
        (Some(live), Some(planner)) => Some(live.max(planner)),
        (rows, planner) => rows.or(planner),
    }
    .filter(|r| *r >= 1.0)
}

struct StatementsBelow {
    count: usize,
    /// As the sentence's `select` reads it: reads, read, writes, write, or both.
    verb: &'static str,
    how_often: String,
    pages: Option<f64>,
}

/// [`StatementsBelow`] for `statements`, `None` without one. Refine says it again once a writer joins them.
fn statements_below<P, C, V, W>(
    workload: Option<&Workload<P, C, V, W>>,
    statements: &[&QueryStat<P, C, V, W>],
    grammar: &culprit_model::GrammarProfile,
) -> Option<StatementsBelow> {
    if statements.is_empty() {
        return None;
    }
    let runs: f64 = statements.iter().map(|entry| entry.executions).sum();
    let reads: Vec<f64> = statements.iter().filter_map(|entry| entry.logical_reads).collect();
    let writes = statements
        .iter()
        .filter(|query| query.text.len() <= MAX_REFINE_SQL_BYTES && is_write_statement(&query.text, grammar))
        .count();
    let one = statements.len() == 1;
    let verb = match (writes, one) {
        (0, true) => "reads",
        (0, false) => "read",
        (1, true) => "writes",
        (w, false) if w == statements.len() => "write",
        _ => "both",
    };
    Some(StatementsBelow {
        count: statements.len(),
        verb,
        how_often: runs_of_all(workload, statements),
        pages: (reads.len() == statements.len()).then(|| (reads.iter().sum::<f64>() / runs.max(1.0)).round()),
    })
}

/// A table whose rows average many kilobytes, most of it in large values.
pub struct LargeTable<
    's,
    P = culprit_model::plan::PortablePlan,
    C = QueryCosts,
    V = PlanVariant,
    W = WaitStat,
    T = TableStat,
> {
    profile: &'static Profile,
    table: &'s T,
    rows: f64,
    size: f64,
    large: f64,
    /// The columns whose type can hold large values, in their order.
    columns: Vec<String>,
    /// The share of its row versions that are dead, when a fifth or more.
    dead: Option<f64>,
    statements: Vec<&'s QueryStat<P, C, V, W>>,
    workload: Option<&'s Workload<P, C, V, W>>,
    /// Whole-row statements a day, where every one's runs came a day at a time.
    runs_a_day: Option<f64>,
    growth: Option<Growth>,
    severity: Severity,
}

/// How the table's size changed since the newest scan at least an hour back: its time and the change.
pub struct Growth {
    taken_at: String,
    delta: f64,
    days: f64,
}

/// What a table of large rows establishes, with the statements listed as whole-row readers.
fn large_table<'s, P, C, V, W, T: RefineTable>(
    admission: &TableContext<'s, P, C, V, W>,
    t: &'s T,
    facts: FindingLargeRows,
    statements: Vec<&'s QueryStat<P, C, V, W>>,
) -> LargeTable<'s, P, C, V, W, T> {
    // The columns that can hold them, from the catalog: nothing is sampled. Which of them hold the bytes isn't known
    // without reading the data: these are the columns that can.
    let FindingLargeRows { rows, size, large } = facts;
    let row = t.table_stat();
    let profile = admission.profile;
    let mut columns: Vec<_> = admission
        .columns
        .iter()
        .filter(|c| {
            c.schema.eq_ignore_ascii_case(&row.schema)
                && c.table.eq_ignore_ascii_case(&row.name)
                && profile.is_large_value_column_type(&c.data_type)
        })
        .collect();
    columns.sort_by_key(|c| c.ordinal);
    let runs: f64 = statements.iter().map(|entry| entry.executions).sum();
    let hot = runs_at_least(admission, &statements, WHOLE_ROW_RUNS_PER_DAY);
    // A day's worth only where every statement's runs came that way.
    let runs_a_day = admission
        .workload
        .filter(|w| statements.iter().all(|entry| w.runs_per_day_of(entry).is_some()))
        .and_then(|w| w.per_day_measured(runs))
        .filter(|_| !statements.is_empty());
    // Growth since the newest scan at least an hour back, when there is one: named by its time, since it is not
    // always the scan just before.
    let name = row.qualified();
    let growth = admission.earlier.and_then(|b| {
        let then = b.bytes(&name)?;
        let days = (format::epoch_seconds(admission.taken_at)? - format::epoch_seconds(&b.taken_at)?) / 86400.0;
        let days = (days >= RATE_MIN_HOURS / 24.0).then_some(days)?;
        Some(Growth { taken_at: b.taken_at.clone(), delta: size - then, days })
    });
    let fast = growth.as_ref().is_some_and(|g| {
        let a_day = g.delta / g.days;
        a_day >= FAST_GROWTH_BYTES && a_day >= FAST_GROWTH_SHARE * size
    });
    let weight = usize::from(hot) + usize::from(fast) + usize::from(size >= BIG_TABLE_BYTES);
    LargeTable {
        profile,
        table: t,
        rows,
        size,
        large,
        columns: columns.iter().map(|c| c.name.clone()).collect(),
        // Dead versions hold their values until VACUUM: said how much of the table they are.
        dead: culprit_check_kit::table_advice::dead_share(row.dead_rows, row.rows).filter(|d| *d >= 0.2),
        workload: admission.workload,
        statements,
        runs_a_day,
        growth,
        severity: match weight {
            0 => Severity::Low,
            1 => Severity::Medium,
            _ => Severity::High,
        },
    }
}

fn words<P, C, V, W, T: RefineTable>(
    large: &LargeTable<'_, P, C, V, W, T>,
    storage: Option<CatalogKey<'static>>,
) -> Words {
    let (t, rows, size, large_bytes) = (large.table.table_stat(), large.rows, large.size, large.large);
    let average = size / rows;
    let share = large_bytes / size;
    let mut f = Words::default();
    let (rows_said, size_said, average_said) = (format::count(rows), format::bytes(size), format::bytes(average));
    f.title =
        t!("check.large_rows.title", table = &t.name, size = &size_said, rows = &rows_said, average = &average_said);
    let shown = first_few(6, large.columns.iter().cloned());
    let mut summary = vec![match (shown.as_slice(), large.columns.len()) {
        ([], _) => t!(
            "check.large_rows.summary.size",
            rows = &rows_said,
            table = &t.name,
            size = &size_said,
            average = &average_said,
            share = share_words(share)
        ),
        ([one], 1) => t!(
            "check.large_rows.summary.size_column",
            rows = &rows_said,
            table = &t.name,
            size = &size_said,
            average = &average_said,
            share = share_words(share),
            column = one
        ),
        (names, n) if n > names.len() => t!(
            "check.large_rows.summary.size_columns_more",
            rows = &rows_said,
            table = &t.name,
            size = &size_said,
            average = &average_said,
            share = share_words(share),
            columns = names.join(", "),
            more = format::digits((n - names.len()).to_string())
        ),
        (names, _) => t!(
            "check.large_rows.summary.size_columns",
            rows = &rows_said,
            table = &t.name,
            size = &size_said,
            average = &average_said,
            share = share_words(share),
            columns = format::list(names)
        ),
    }];
    if large.profile.compresses_large_values_out_of_line() {
        summary.extend(large.profile.check_words().compressed_large_values.map(|word| word()));
    }
    if let Some(dead) = large.dead {
        summary.push(t!("check.large_rows.summary.dead", share = format::percent(dead)));
    }
    if let Some(below) = statements_below(large.workload, &large.statements, large.profile.grammar()) {
        summary.push(match below.pages.zip(page_bytes(large.profile)) {
            Some((pages, page)) => t!(
                "check.large_rows.summary.statements_pages",
                n = below.count,
                verb = below.verb,
                how_often = &below.how_often,
                pages = format::count(pages),
                bytes = format::bytes(pages * page)
            ),
            None => t!(
                "check.large_rows.summary.statements",
                n = below.count,
                verb = below.verb,
                how_often = &below.how_often
            ),
        });
    }
    if let Some(g) = &large.growth {
        let when = format::when_phrase(&g.taken_at);
        let a_day = g.delta / g.days;
        summary.push(if g.delta >= MB && g.days >= PER_DAY_MIN_HOURS / 24.0 {
            t!(
                "check.large_rows.summary.grew_a_day",
                delta = format::bytes(g.delta),
                when = &when,
                a_day = format::bytes(a_day)
            )
        } else if g.delta >= MB {
            t!(
                "check.large_rows.summary.grew",
                delta = format::bytes(g.delta),
                span = culprit_model::span::span_words(g.days * 24.0),
                when = &when
            )
        } else if g.delta <= -MB {
            t!("check.large_rows.summary.smaller", delta = format::bytes(-g.delta), when = &when)
        } else {
            t!("check.large_rows.summary.not_grown", when = &when)
        });
    }
    f.summary = summary.join(" ");
    f.impact_label = t!("check.large_rows.impact", size = &size_said, average = &average_said);
    f.metric_labels = metrics(large)
        .iter()
        .map(|metric| culprit_model::i18n::t(metric.key.as_ref().expect("labeled metric").as_str(), &[]))
        .collect();
    f.fix = Some(Fix {
        summary: std::iter::once(t!("check.large_rows.fix.read_columns"))
            .chain(storage.map(|key| culprit_model::i18n::t(key, &[])))
            .collect::<Vec<_>>()
            .join(" "),
        sql: None,
        cost: None,
    });
    let compare_time = if large.statements.is_empty() {
        t!("check.large_rows.verify.record_runs")
    } else {
        large
            .workload
            .filter(|workload| !workload.is_windowed())
            .map(|workload| {
                let queries = t!("check.large_rows.verify.changed_statements");
                let between = t!("check.large_rows.verify.compare_time_per_run");
                [
                    t!("queries.verify.running_totals", source = workload.source_name(), queries = queries),
                    t!(
                        "queries.verify.what_changed",
                        command = crate::indexes::wording::WHAT_CHANGED_COMMAND,
                        between = between
                    ),
                ]
                .join(" ")
            })
            .unwrap_or_else(|| t!("check.large_rows.verify.compare_windows"))
    };
    f.verify = vec![
        [t!("check.large_rows.verify.read_fewer"), compare_time, t!("check.large_rows.verify.rewritten")].join(" "),
        t!("check.large_rows.verify.smaller_values"),
    ];
    f.caveats = vec![t!("check.large_rows.caveat.reserved")];
    f
}

#[cfg(test)]
mod tests;
