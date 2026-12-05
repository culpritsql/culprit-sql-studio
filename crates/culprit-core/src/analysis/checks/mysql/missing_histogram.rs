//! The `missing-histogram` check: Columns that heavy queries filter on with no index leading on them and no histogram (MySQL 8 COLUMN_STATISTICS, MariaDB mysql.column_stats), so the optimizer assumes a fixed share of rows match.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::finding::FindingRole;

use crate::analysis::checks::config::kit;
use crate::analysis::checks::signals::*;
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use crate::engines::HistogramStrategy;

pub fn missing_histogram_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.missing_histogram.info.title"),
        category: Category::Maintenance,
        engines: vec![crate::engine_ids::MYSQL],
        requires: vec![],
        description: t!("check.missing_histogram.info.description"),
    }
}

check!(
    MissingHistogramCheck: missing_histogram_info,
    decide = guessed_filters, policy = plans,
    render = missing_histogram_finding,
    case<'s> = (EngineAccess, GuessedFilter<'s>),
    evidence = &[Evidence::Query(QueryMeasure::Histograms)],
);

/// A table whose heavy statements filter on columns the optimizer has only its fixed guess for.
#[derive(Clone)]
pub struct GuessedFilter<'s> {
    schema: String,
    table: String,
    /// The columns no index leads with and no histogram describes.
    columns: Vec<String>,
    /// The share EXPLAIN showed for the step, in percent: the guess.
    guess: f64,
    queries: Vec<&'s QueryStat>,
    histogram_strategy: HistogramStrategy,
    severity: Severity,
    impact: Option<(f64, Option<f64>)>,
}

/// The table name a plan node reads, without schema or quotes.
pub(super) fn node_table(object: &str) -> String {
    object.rsplit('.').next().unwrap_or(object).trim_matches(|c| matches!(c, '`' | '"' | '[' | ']')).to_string()
}

/// Per table: the columns the optimizer guesses about, the guessed share EXPLAIN showed, and the queries.
pub(super) type Guessed<'a> = (Vec<String>, f64, Vec<&'a QueryStat>);

/// Whether the optimizer has nothing to choose with an estimate for this step: one table read in full, with no index
/// it could use for the filter (no possible key) or for the order (none leads with a column it sorts or groups by).
/// A histogram changes a plan through a choice, a join order or an index; here the scan is the only way in, and a
/// better estimate leaves it as it is.
fn no_choice(snapshot: &Snapshot, q: &QueryStat, plan: &crate::Plan, node: &crate::PlanNode) -> bool {
    let mut tables: Vec<String> =
        plan.nodes().iter().filter_map(|n| n.object.as_deref()).map(|o| node_table(o).to_ascii_lowercase()).collect();
    tables.sort();
    tables.dedup();
    let possible_keys = !node.facts().possible_index_names.is_empty();
    let table = node.object.as_deref().map(node_table).unwrap_or_default();
    let lower = q.text.to_ascii_lowercase().replace('`', "");
    let ordered =
        ["order by", "group by"].iter().filter_map(|clause| lower.rfind(clause).map(|at| &lower[at..])).any(|rest| {
            snapshot
                .indexes
                .iter()
                .filter(|i| i.table.eq_ignore_ascii_case(&table))
                .filter_map(|i| i.key_names().first().cloned())
                .any(|column| mentions_word(rest, &column.to_ascii_lowercase()))
        });
    tables.len() == 1 && node.kind == crate::NodeKind::Scan && !possible_keys && !ordered
}

fn guessed_filters<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> Vec<(EngineAccess, GuessedFilter<'s>)> {
    decide(snapshot, access, plans).into_iter().map(|case| (access, case)).collect()
}

fn decide<'s>(snapshot: &'s Snapshot, access: EngineAccess, plans: crate::CheckPlans<'_>) -> Vec<GuessedFilter<'s>> {
    let Some(histograms) = snapshot.histograms.as_ref() else { return Vec::new() };
    let histogram_strategy = access
        .profile()
        .product(&snapshot.server.product)
        .and_then(|product| product.histogram)
        .unwrap_or(HistogramStrategy::AnalyzeUpdateHistogram);
    let has_histogram = |table: &str, column: &str| {
        histograms.iter().any(|h| h.table.eq_ignore_ascii_case(table) && h.column.eq_ignore_ascii_case(column))
    };
    let leads_index = |table: &str, column: &str| {
        snapshot.indexes.iter().any(|i| {
            i.table.eq_ignore_ascii_case(table) && i.key_names().first().is_some_and(|c| c.eq_ignore_ascii_case(column))
        })
    };
    let mut by_table: BTreeMap<(String, String), Guessed> = BTreeMap::new();
    let mut heavy: Vec<_> =
        app_queries_in(snapshot, access).filter_map(|q| Some((q, check_query_plan(q, Some(plans))?.wire()))).collect();
    heavy.sort_by(|(a, _), (b, _)| b.total_time_ms.total_cmp(&a.total_time_ms));
    for (q, plan) in heavy.into_iter().take(20) {
        for node in plan.nodes() {
            let (Some(object), Some(predicate)) = (node.object.as_deref(), node.predicate.as_deref()) else { continue };
            let table = node_table(object);
            let Some(stat) = snapshot.tables.iter().find(|t| t.name.eq_ignore_ascii_case(&table)) else { continue };
            if stat.rows.unwrap_or(0.0) < 1_000.0 {
                continue;
            }
            // MySQL prints typed literals as TIMESTAMP'…' and DATE'…'; they are values like any quoted one.
            let predicate = predicate.replace('`', "").replace("TIMESTAMP'", "'").replace("DATE'", "'");
            let columns = predicate_columns(&predicate);
            // The key parts of the index the step reads are counted from the index itself (MySQL dives into it for a
            // range), not guessed.
            let facts = node.facts();
            let key_parts = &facts.used_key_parts;
            let guessed: Vec<String> = columns
                .equality
                .iter()
                .chain(columns.range.iter())
                .filter(|c| !leads_index(&table, c) && !has_histogram(&table, c))
                .filter(|c| !key_parts.iter().any(|k| k.eq_ignore_ascii_case(c)))
                .cloned()
                .collect();
            if guessed.is_empty() {
                continue;
            }
            // Only a step whose estimate is the optimizer's fixed guess: MySQL's 10% for =, a third for ranges, a ninth
            // for BETWEEN (and their products for several conditions); MariaDB without statistics for the column counts
            // the condition as keeping every row, 100%. Anything else came from somewhere other than a guess.
            let Some(filtered) = node.facts().estimated_filtered_percent else { continue };
            let guess = match histogram_strategy {
                HistogramStrategy::AnalyzePersistent => (filtered - 100.0).abs() < 0.01,
                HistogramStrategy::AnalyzeUpdateHistogram => culprit_plans::insights::fixed_filtered_guess(
                    filtered,
                    culprit_plans::insights::condition_count(&predicate),
                ),
            };
            if !guess || no_choice(snapshot, q, plan, node) {
                continue;
            }
            let entry = by_table.entry((stat.schema.clone(), stat.name.clone())).or_default();
            for c in guessed {
                if !entry.0.iter().any(|e| e.eq_ignore_ascii_case(&c)) {
                    entry.0.push(c);
                }
            }
            entry.1 = filtered;
            if !entry.2.iter().any(|e| e.id == q.id) {
                entry.2.push(q);
            }
        }
    }
    by_table
        .into_iter()
        .map(|((schema, table), (columns, guess, queries))| {
            let share = query_impact(snapshot, &queries).map(|i| i.share).unwrap_or(0.0);
            // A fixed guess the plan shows, behind a real amount of time (the rule every time-based finding follows), on
            // the basis its share is on.
            let severity =
                if share >= 0.05 && severity_for_statement_share(snapshot, &queries, share) >= Severity::Medium {
                    Severity::Medium
                } else {
                    Severity::Low
                };
            GuessedFilter {
                schema,
                table,
                columns,
                guess,
                impact: query_impact(snapshot, &queries).map(|impact| (impact.share, impact.per_day_ms)),
                queries,
                histogram_strategy,
                severity,
            }
        })
        .collect()
}

fn missing_histogram_finding(snapshot: &Snapshot, (access, case): (EngineAccess, GuessedFilter<'_>)) -> Finding {
    let dialect = access.profile().dialect();
    let words = words(
        &case,
        engine_name(snapshot, access),
        |schema, table| dialect.qualified(&[schema, table]),
        |name| dialect.quote(name),
    );
    let verdict = verdict(&case);
    kit::assemble_finding("missing-histogram", evidence(case), verdict, words)
}

fn evidence(case: GuessedFilter<'_>) -> Decision<GuessedFilter<'_>> {
    let name = format!("{}.{}", case.schema, case.table);
    let columns = case.columns.clone();
    let query_refs = query_refs(&case.queries);
    let guess = case.guess;
    let impact = case.impact;
    let severity = case.severity;
    let mut decision = kit::decision(case, &name, subject(SubjectKind::Table, &name));
    decision.facts.focuses_plan_view = true;
    decision.facts.histogram_columns = columns.clone();
    decision.evidence.queries = query_refs;
    if let Some((share, per_day_ms)) = impact {
        decision.evidence.impact.db_time_share = Some(share);
        decision.evidence.impact.time_ms_per_day = per_day_ms;
        decision.evidence.impact.score = ScoreBasis::Explicit(score_for_share(share).max(base_score(severity)));
    }
    decision.evidence.metrics = vec![
        kit::text(crate::key!("check.missing_histogram.metric.columns"), columns.join(", ")),
        kit::numeric(crate::key!("check.missing_histogram.metric.filtered"), guess / 100.0, Unit::Ratio),
    ];
    decision
}

fn verdict(case: &GuessedFilter<'_>) -> Verdict {
    Verdict {
        category: Category::Maintenance,
        severity: case.severity,
        confidence: Confidence::High,
        actionability: Default::default(),
    }
}

fn words(
    case: &GuessedFilter<'_>,
    engine: &str,
    qualified: impl Fn(&str, &str) -> String,
    quote: impl Fn(&str) -> String,
) -> Words {
    let GuessedFilter { schema, table, columns, guess, queries, histogram_strategy, .. } = case;
    let mut words = Words::default();
    if let Some((share, _)) = case.impact {
        words.impact_label = culprit_model::format::database_time_share(share);
        words.impact_label_key = crate::key!("support.impact.share").to_string();
    }
    let list = format::list(columns);
    words.title = match histogram_strategy {
        HistogramStrategy::AnalyzePersistent => {
            t!("check.missing_histogram.title.mariadb", engine = engine, table = table, columns = &list)
        }
        HistogramStrategy::AnalyzeUpdateHistogram => {
            t!("check.missing_histogram.title.mysql", engine = engine, table = table, columns = &list)
        }
    };
    // MariaDB doesn't guess a share: without statistics for a column it counts the condition as keeping every row.
    words.summary = match (histogram_strategy, queries.as_slice()) {
        (HistogramStrategy::AnalyzePersistent, [one]) => t!(
            "check.missing_histogram.summary.mariadb_one",
            handle = capitalize(&query_handle(one)),
            table = table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.0}")
        ),
        (HistogramStrategy::AnalyzePersistent, _) => t!(
            "check.missing_histogram.summary.mariadb_many",
            count = queries.len().to_string(),
            table = table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.0}")
        ),
        (HistogramStrategy::AnalyzeUpdateHistogram, [one]) => t!(
            "check.missing_histogram.summary.mysql_one",
            handle = capitalize(&query_handle(one)),
            table = table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.2}")
        ),
        (HistogramStrategy::AnalyzeUpdateHistogram, _) => t!(
            "check.missing_histogram.summary.mysql_many",
            count = queries.len().to_string(),
            table = table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.2}")
        ),
    };
    words.metric_labels =
        vec![t!("check.missing_histogram.metric.columns"), t!("check.missing_histogram.metric.filtered")];
    let target = qualified(schema, table);
    let quoted = columns.iter().map(|column| quote(column)).collect::<Vec<_>>().join(", ");
    words.fix = Some(match histogram_strategy {
        HistogramStrategy::AnalyzePersistent => Fix {
            summary: t!("check.missing_histogram.fix.mariadb"),
            sql: Some(format!("ANALYZE TABLE {target} PERSISTENT FOR COLUMNS ({quoted}) INDEXES ();")),
            cost: Some(t!("check.missing_histogram.fix.cost_mariadb")),
        },
        HistogramStrategy::AnalyzeUpdateHistogram => Fix {
            summary: t!("check.missing_histogram.fix.mysql"),
            sql: Some(format!("ANALYZE TABLE {target} UPDATE HISTOGRAM ON {quoted} WITH 64 BUCKETS;")),
            cost: Some(t!("check.missing_histogram.fix.cost_mysql")),
        },
    });
    words.verify = vec![t!("check.missing_histogram.verify")];
    words
}

struct HistogramInput<'a> {
    product_name: &'static str,
    cases: Vec<GuessedFilter<'a>>,
}

pub struct MissingHistogramDiagnosis<'a>(kit::Bound<HistogramInput<'a>>);

impl<'a> MissingHistogramDiagnosis<'a> {
    pub fn from_snapshot(
        snapshot: &'a Snapshot,
        access: EngineAccess,
        plans: crate::CheckPlans<'_>,
    ) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(crate::engine_ids::MYSQL)?;
        kit::Bound::from_snapshot(
            snapshot,
            HistogramInput { product_name: engine_name(snapshot, access), cases: decide(snapshot, access, plans) },
        )
        .map(Self)
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("missing-histogram", Category::Maintenance, kit::MYSQL);
    declaration.refine_role = Some(FindingRole::MissingHistogram);
    declaration.requires = &[Requirement::Observed(|scan| scan.base().fields().histograms.is_some())];
    declaration
});

impl<'a> Diagnosis for MissingHistogramDiagnosis<'a> {
    type Case<'s> = (&'static str, GuessedFilter<'a>);

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        let input = self.0.read(scan)?;
        Ok(input
            .cases
            .iter()
            .cloned()
            .map(evidence)
            .map(|decision| kit::map_case(decision, |case| (input.product_name, case)))
            .collect())
    }

    fn verdict(&self, (_, case): &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, (product, case): &Self::Case<'_>) -> Words {
        words(
            case,
            product,
            |schema, table| wording.qualified_name(&[schema, table]),
            |name| wording.quote_identifier(name),
        )
    }
}

culprit_check_kit::diagnose!(MissingHistogramDiagnosis<'_>);

#[cfg(test)]
#[test]
fn refused_plan_neither_supplies_histogram_evidence_nor_takes_a_slot() {
    let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MYSQL);
    snapshot.histograms = Some(Vec::new());
    let table = snapshot.tables.iter().find(|t| t.rows.unwrap_or_default() >= 1_000.0).unwrap().qualified();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut query = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    query.text = format!("SELECT * FROM {table} WHERE shipped = ?");
    let plan = query.plan.as_mut().unwrap();
    crate::analysis::plan_fixture::edit(plan, |plan| {
        plan.root.object = Some(table);
        plan.root.kind = crate::NodeKind::Seek;
        plan.root.children.clear();
        plan.root.predicate = Some("shipped = 1".into());
        plan.root.facts_mut().estimated_filtered_percent = Some(10.0);
        plan.root.facts_mut().used_key_parts.clear();
    });
    let mut excluded = query.clone();
    excluded.id = "excluded".into();
    excluded.total_time_ms = 100_000.0;
    let foreign = excluded.plan.as_mut().unwrap();
    *foreign = crate::analysis::plan_fixture::for_owner(foreign, culprit_core::engine_ids::POSTGRES);
    crate::analysis::plan_fixture::edit(foreign, |foreign| {
        foreign.root.predicate = Some("refunded = 1".into());
    });

    let mut filler = query.clone();
    crate::analysis::plan_fixture::edit(filler.plan.as_mut().unwrap(), |plan| plan.root.predicate = None);
    filler.total_time_ms = 50_000.0;
    query.id = "last-admitted".into();
    query.total_time_ms = 10_000.0;
    *queries = vec![excluded];
    queries.extend((0..19).map(|i| {
        let mut filler = filler.clone();
        filler.id = format!("filler-{i}");
        filler
    }));
    queries.push(query);
    let findings = crate::analysis::assert_refused_plan_is_absent(&mut snapshot, &MissingHistogramCheck, 0);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].queries[0].id, "last-admitted");
}
