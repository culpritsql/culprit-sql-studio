//! Match measured optimizer guesses to known histogram and index catalogs.

use crate::MysqlCheck;
use crate::index_advice::table_statement;
use culprit_model::{AdviceIdentifierQuote, SuggestedSql};
use culprit_mysql_portable::advice_fragments as sql;
use std::{collections::BTreeMap, sync::LazyLock};

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue,
    Scan, ScoreBasis, Verdict, Wording, Words,
    evidence::requirements::{QueryMeasure, Requirement},
    predicate_columns::predicate_columns,
    statement_handle::mentions_word,
    workload_finding::{query_impact, severity_for_statement_share},
};
use culprit_model::{
    EngineRefusal, Fix, HistogramStrategy, MetricKey, Result, Severity, SnapshotBase, Unit,
    catalog::{ColumnHistogram, IndexStat},
    finding::{Category, Confidence, FindingFacts, FindingRole, QueryRef, Subject, SubjectKind},
    format, key,
    plan::{NodeKind, PortablePlan},
    t,
    workload::QueryStat,
};

fn observed_position(base: &SnapshotBase, target: &culprit_model::PlanRelationName) -> Option<usize> {
    let schema = if target.schema.is_none() && target.catalog.is_none() {
        None
    } else {
        Some(culprit_check_kit::index_findings::relation_target_in(&base.fields().server.database, target)?.0)
    };
    base.table_match(schema, target.relation.as_str())?.position()
}

/// Admit this owner's plans before taking the most expensive statements.
/// A plan from another engine cannot supply histogram evidence or spend a slot.
pub fn histogram_queries<F: culprit_model::plan::NativePlanFacts, C, V, W>(
    base: &SnapshotBase,
    originals: &[QueryStat<culprit_model::plan::PlanWire<F>, C, V, W>],
    plans: culprit_model::CheckPlans<'_>,
) -> Result<Vec<HistogramQuery>> {
    Ok(culprit_check_kit::statement_handle::application_plan_rows(base, originals, plans)?
        .filter_map(|(position, query, reading)| {
            let plan = reading.portable().filter(|plan| plan.engine == crate::ID)?;
            Some(HistogramQuery {
                id: query.id.clone(),
                position,
                total_time_ms: query.total_time_ms,
                steps: histogram_steps(base, &query.text, plan),
            })
        })
        .collect())
}

pub fn histogram_steps(base: &SnapshotBase, query: &str, plan: &PortablePlan) -> Vec<HistogramStep> {
    if plan.engine != crate::ID || base.fields().server.engine != plan.engine {
        return Vec::new();
    }
    let nodes: Vec<_> = plan
        .nodes()
        .into_iter()
        .filter_map(|node| {
            let position = observed_position(base, node.names.relation.as_ref()?)?;
            Some((node, position))
        })
        .collect();
    let Some((_, first)) = nodes.first() else { return Vec::new() };
    let one_table = nodes.iter().all(|(_, position)| position == first);
    let lower = query.to_ascii_lowercase().replace('`', "");
    let ordering_clauses = ["order by", "group by"]
        .iter()
        .filter_map(|clause| lower.rfind(clause).map(|start| &lower[start..]))
        .collect::<Vec<_>>();
    nodes
        .into_iter()
        .filter_map(|(node, position)| {
            let table = &base.fields().tables[position];
            let predicate =
                node.predicate.as_deref()?.replace('`', "").replace("TIMESTAMP'", "'").replace("DATE'", "'");
            let columns = predicate_columns(&predicate);
            let facts = node.facts();
            let ordering_columns = base
                .indexes_on(&table.schema, &table.name)
                .filter_map(|index| index.key_names().first().map(|name| (*name).to_owned()))
                .filter(|column| ordering_clauses.iter().any(|text| mentions_word(text, &column.to_ascii_lowercase())))
                .collect();
            Some(HistogramStep {
                table: table.name.clone(),
                schema: table.schema.clone(),
                rows: table.rows,
                predicate_columns: columns.equality.into_iter().chain(columns.range).collect(),
                index_key_parts: facts.used_key_parts.clone(),
                estimated_filtered_percent: facts.estimated_filtered_percent,
                conditions: culprit_model::plan::condition_count(&predicate),
                one_table_scan: one_table && node.kind == NodeKind::Scan,
                has_possible_key: !facts.possible_index_names.is_empty(),
                ordering_columns,
            })
        })
        .collect()
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MysqlCheck::MissingHistogram,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Query(QueryMeasure::Histograms)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.missing_histogram.info.title"),
            description: culprit_model::t!("check.missing_histogram.info.description"),
        },
    );
    declaration.refine_role = Some(FindingRole::MissingHistogram);
    static ENGINES: &[culprit_model::EngineId] = &[crate::ID];
    declaration.applicability = Applicability::Engines(ENGINES);
    declaration
});

pub struct HistogramDiagnosis {
    queries: Contributed<Vec<HistogramQuery>>,
}

impl HistogramDiagnosis {
    pub fn bind(queries: Contributed<Vec<HistogramQuery>>) -> Self {
        Self { queries }
    }
}

enum AffectedStatements<'a> {
    One(&'a QueryStat),
    Many(usize),
}

pub struct HistogramCase<'a> {
    strategy: HistogramStrategy,
    table: String,
    schema: String,
    columns: Vec<String>,
    guess: f64,
    severity: Severity,
    impact: Option<QueryImpact>,
    statements: AffectedStatements<'a>,
}

impl Diagnosis for HistogramDiagnosis {
    type Case<'s> = HistogramCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let queries = scan.contribution(&self.queries)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else {
            return Ok(Vec::new());
        };
        for query in queries {
            let present = workload.queries.get(query.position).is_some_and(|row| row.id == query.id);
            if !present {
                return Err(EngineRefusal::InvalidSource.into());
            }
        }
        let catalog = HistogramCatalog { indexes: &fields.indexes, histograms: fields.histograms.as_deref() };
        let strategy = scan
            .engine()
            .spec()
            .product(&scan.server().product)
            .and_then(|product| product.histogram)
            .unwrap_or(HistogramStrategy::AnalyzeUpdateHistogram);
        let cases = decide_missing_histograms(queries, &catalog, strategy, |queries| {
            let rows = queries.iter().map(|query| &workload.queries[query.position]).collect::<Vec<_>>();
            let impact = query_impact(workload, &rows)?;
            Some(QueryImpact {
                share: impact.share,
                per_day_ms: impact.per_day_ms,
                measured_grade: severity_for_statement_share(workload, &rows, impact.share),
            })
        });
        Ok(cases
            .into_iter()
            .filter_map(|case| {
                let table = scan.base().table(&case.schema, &case.table)?;
                let subject_key = table.qualified();
                let subject = Subject { kind: SubjectKind::Table, name: subject_key.clone() };
                let facts = FindingFacts {
                    focuses_plan_view: true,
                    histogram_columns: case.columns.clone(),
                    catalog_refs: vec![table.into()],
                    ..Default::default()
                };
                let impact = case.impact.as_ref().map_or_else(ImpactEvidence::default, |impact| ImpactEvidence {
                    db_time_share: Some(impact.share),
                    time_ms_per_day: impact.per_day_ms,
                    score: ScoreBasis::Explicit(
                        culprit_check_kit::share_score(impact.share)
                            .max(culprit_check_kit::severity_score(case.severity)),
                    ),
                });
                let evidence = Evidence {
                    impact,
                    queries: case
                        .queries
                        .iter()
                        .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
                        .collect(),
                    metrics: vec![
                        MetricEvidence {
                            key: Some(
                                MetricKey::parse(key!("check.missing_histogram.metric.columns"))
                                    .expect("declared metric key"),
                            ),
                            value: MetricValue::Name(case.columns.join(", ")),
                        },
                        MetricEvidence {
                            key: Some(
                                MetricKey::parse(key!("check.missing_histogram.metric.filtered"))
                                    .expect("declared metric key"),
                            ),
                            value: MetricValue::Number { value: case.guess / 100.0, unit: Unit::Ratio },
                        },
                    ],
                    ..Default::default()
                };
                let statements = match case.queries.as_slice() {
                    [one] => AffectedStatements::One(&workload.queries[one.position]),
                    rows => AffectedStatements::Many(rows.len()),
                };
                let case = HistogramCase {
                    strategy: case.histogram_strategy,
                    table: case.table,
                    schema: case.schema,
                    columns: case.columns,
                    guess: case.guess,
                    severity: case.severity,
                    impact: case.impact,
                    statements,
                };
                Some(Decision {
                    case,
                    subject_key,
                    subject,
                    evidence,
                    facts,
                    rate_basis: Default::default(),
                    tense: Default::default(),
                })
            })
            .collect())
    }

    fn verdict(&self, case: &HistogramCase<'_>) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: case.severity,
            confidence: Confidence::High,
            actionability: Default::default(),
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &HistogramCase<'_>) -> Words {
        let profile = wording.profile();
        let name = profile.product(&wording.server().product).map_or_else(|| profile.label(), |product| product.label);
        words(wording, case, name)
    }
}

culprit_check_kit::diagnose!(HistogramDiagnosis);

/// Facts projected from an admitted plan. The owner chooses candidates and combines the observed catalog evidence.
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HistogramStep {
    pub schema: String,
    pub table: String,
    pub rows: Option<f64>,
    pub predicate_columns: Vec<String>,
    pub index_key_parts: Vec<String>,
    pub estimated_filtered_percent: Option<f64>,
    pub conditions: usize,
    /// A scan of the only table referenced by this plan.
    pub one_table_scan: bool,
    pub has_possible_key: bool,
    /// Columns the outer statement orders or groups on, using the admitted SQL grammar.
    pub ordering_columns: Vec<String>,
}

pub struct HistogramCatalog<'s> {
    pub indexes: &'s [IndexStat],
    /// Collected empty metadata still authorizes a claim about a missing histogram.
    pub histograms: Option<&'s [ColumnHistogram]>,
}

impl HistogramCatalog<'_> {
    fn leads_index(&self, step: &HistogramStep, column: &str) -> bool {
        self.indexes.iter().any(|index| {
            index.schema.eq_ignore_ascii_case(&step.schema)
                && index.table.eq_ignore_ascii_case(&step.table)
                && index.key_names().first().is_some_and(|key| key.eq_ignore_ascii_case(column))
        })
    }

    fn has_histogram(histograms: &[ColumnHistogram], step: &HistogramStep, column: &str) -> bool {
        histograms.iter().any(|histogram| {
            histogram.schema.eq_ignore_ascii_case(&step.schema)
                && histogram.table.eq_ignore_ascii_case(&step.table)
                && histogram.column.eq_ignore_ascii_case(column)
        })
    }
}

#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HistogramQuery {
    pub id: String,
    pub position: usize,
    pub total_time_ms: f64,
    pub steps: Vec<HistogramStep>,
}
pub struct QueryImpact {
    pub share: f64,
    pub per_day_ms: Option<f64>,
    /// Grade on the same measurement basis as the share.
    pub measured_grade: Severity,
}
pub struct GuessedFilter<'s> {
    pub schema: String,
    pub table: String,
    pub columns: Vec<String>,
    pub guess: f64,
    pub queries: Vec<&'s HistogramQuery>,
    pub histogram_strategy: HistogramStrategy,
    pub severity: Severity,
    pub impact: Option<QueryImpact>,
}

pub fn decide_missing_histograms<'s>(
    queries_with_admitted_plans: &'s [HistogramQuery],
    catalog: &HistogramCatalog<'_>,
    strategy: HistogramStrategy,
    impact: impl Fn(&[&HistogramQuery]) -> Option<QueryImpact>,
) -> Vec<GuessedFilter<'s>> {
    let Some(histograms) = catalog.histograms else {
        return Vec::new();
    };
    let mut queries = queries_with_admitted_plans.iter().collect::<Vec<_>>();
    queries.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms));
    let mut by_table = BTreeMap::<(String, String), (Vec<String>, f64, Vec<&HistogramQuery>)>::new();
    for query in queries {
        for step in &query.steps {
            if step.rows.unwrap_or(0.0) < 1_000.0 {
                continue;
            }
            if step.one_table_scan
                && !step.has_possible_key
                && !step.ordering_columns.iter().any(|column| catalog.leads_index(step, column))
            {
                continue;
            }
            let candidates = step
                .predicate_columns
                .iter()
                .filter(|column| {
                    !catalog.leads_index(step, column)
                        && !HistogramCatalog::has_histogram(histograms, step, column)
                        && !step.index_key_parts.iter().any(|key| key.eq_ignore_ascii_case(column))
                })
                .collect::<Vec<_>>();
            if candidates.is_empty() {
                continue;
            }
            let Some(guess) = step.estimated_filtered_percent else {
                continue;
            };
            let fixed = match strategy {
                HistogramStrategy::AnalyzePersistent => (guess - 100.0).abs() < 0.01,
                HistogramStrategy::AnalyzeUpdateHistogram => {
                    culprit_model::plan::fixed_filtered_guess(guess, step.conditions)
                }
            };
            if !fixed {
                continue;
            }
            let entry = by_table.entry((step.schema.clone(), step.table.clone())).or_default();
            for column in candidates {
                if !entry.0.iter().any(|already| already.eq_ignore_ascii_case(column)) {
                    entry.0.push(column.clone());
                }
            }
            entry.1 = guess;
            if !entry.2.iter().any(|already| already.id == query.id) {
                entry.2.push(query);
            }
        }
    }
    by_table
        .into_iter()
        .map(|((schema, table), (columns, guess, queries))| {
            let impact = impact(&queries);
            let severity = if impact
                .as_ref()
                .is_some_and(|impact| impact.share >= 0.05 && impact.measured_grade >= Severity::Medium)
            {
                Severity::Medium
            } else {
                Severity::Low
            };
            GuessedFilter { schema, table, columns, guess, queries, histogram_strategy: strategy, severity, impact }
        })
        .collect()
}

fn words(wording: &Wording<'_>, case: &HistogramCase<'_>, engine: &str) -> Words {
    let HistogramCase { schema, table, columns, guess, statements, strategy: histogram_strategy, .. } = case;
    let mut words = Words::default();
    if let Some(impact) = &case.impact {
        words.impact_label = culprit_model::format::database_time_share(impact.share);
        words.impact_label_key = culprit_model::key!("support.impact.share").to_string();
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
    words.summary = match (histogram_strategy, statements) {
        (HistogramStrategy::AnalyzePersistent, AffectedStatements::One(one)) => t!(
            "check.missing_histogram.summary.mariadb_one",
            handle = wording.query_handle_of(one).leading_words(),
            table = table,
            columns = &list,
            engine = engine,
            guess = format::digits(format!("{guess:.0}"))
        ),
        (HistogramStrategy::AnalyzePersistent, AffectedStatements::Many(count)) => t!(
            "check.missing_histogram.summary.mariadb_many",
            count = format::digits(count.to_string()),
            table = table,
            columns = &list,
            engine = engine,
            guess = format::digits(format!("{guess:.0}"))
        ),
        (HistogramStrategy::AnalyzeUpdateHistogram, AffectedStatements::One(one)) => t!(
            "check.missing_histogram.summary.mysql_one",
            handle = wording.query_handle_of(one).leading_words(),
            table = table,
            columns = &list,
            engine = engine,
            guess = format::digits(format!("{guess:.2}"))
        ),
        (HistogramStrategy::AnalyzeUpdateHistogram, AffectedStatements::Many(count)) => t!(
            "check.missing_histogram.summary.mysql_many",
            count = format::digits(count.to_string()),
            table = table,
            columns = &list,
            engine = engine,
            guess = format::digits(format!("{guess:.2}"))
        ),
    };
    words.metric_labels =
        vec![t!("check.missing_histogram.metric.columns"), t!("check.missing_histogram.metric.filtered")];
    let sql = Some(histogram_sql(histogram_strategy, schema, table, columns));
    words.fix = Some(match histogram_strategy {
        HistogramStrategy::AnalyzePersistent => Fix {
            summary: t!("check.missing_histogram.fix.mariadb"),
            sql,
            cost: Some(t!("check.missing_histogram.fix.cost_mariadb")),
        },
        HistogramStrategy::AnalyzeUpdateHistogram => Fix {
            summary: t!("check.missing_histogram.fix.mysql"),
            sql,
            cost: Some(t!("check.missing_histogram.fix.cost_mysql")),
        },
    });
    words.verify = vec![t!("check.missing_histogram.verify")];
    words
}

pub(crate) fn histogram_sql(
    strategy: &HistogramStrategy,
    schema: &str,
    table: &str,
    columns: &[String],
) -> SuggestedSql {
    let (begin, end) = match strategy {
        HistogramStrategy::AnalyzePersistent => (sql::PERSISTENT_COLUMNS, sql::PERSISTENT_INDEXES),
        HistogramStrategy::AnalyzeUpdateHistogram => (sql::UPDATE_HISTOGRAM, sql::HISTOGRAM_BUCKETS),
    };
    let mut statement = table_statement(sql::ANALYZE_TABLE, schema, table);
    statement.fragment(begin);
    for (index, column) in columns.iter().enumerate() {
        if index > 0 {
            statement.fragment(sql::COMMA_SPACE);
        }
        statement.identifier(column, AdviceIdentifierQuote::Engine);
    }
    statement.fragment(end);
    SuggestedSql::advice(statement.build())
}
