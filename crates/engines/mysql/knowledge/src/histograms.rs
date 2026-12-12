//! Match measured optimizer guesses to known histogram and index catalogs.

use culprit_model::{AdviceIdentifierQuote, AdviceSql, SuggestedSql};
use culprit_mysql_portable::{PROFILE, advice_fragments as sql};
use std::{collections::BTreeMap, sync::LazyLock};

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue,
    Scan, ScoreBasis, Verdict, Wording, Words,
    evidence::Requirement,
    predicate_columns::predicate_columns,
    statement_handle::{Handle, capitalize, mentions_word},
    workload_finding::{query_impact, severity_for_statement_share},
};
use culprit_model::{
    CheckId, EngineRefusal, Fix, HistogramStrategy, MetricKey, Result, Severity, SnapshotBase, Unit,
    catalog::{ColumnHistogram, IndexStat},
    finding::{Category, Confidence, FindingFacts, FindingRole, QueryRef, Subject, SubjectKind},
    format, key,
    plan::{NodeKind, PortablePlan},
    t,
    workload::QueryStat,
};

/// This engine cannot add included columns to an existing index.
pub fn cannot_include_columns(server: &culprit_model::ServerInfo) -> String {
    t!("common.widen_index.no_include", engine = culprit_mysql_portable::PROFILE.server_name(server))
}

pub fn restore_index_visibility(server: &culprit_model::ServerInfo, schema: &str, table: &str, index: &str) -> Fix {
    use culprit_model::IndexVisibility;
    let profile = &culprit_mysql_portable::PROFILE;
    let product = if server.engine == crate::ID {
        profile.product(&server.product).unwrap_or(&culprit_mysql_portable::PRIMARY_PRODUCT)
    } else {
        &culprit_mysql_portable::PRIMARY_PRODUCT
    };
    let (visibility, summary) = match product.index_visibility.unwrap_or(IndexVisibility::Invisible) {
        IndexVisibility::Ignored => (sql::INDEX_NOT_IGNORED, t!("common.bring_back.mariadb", index = index)),
        IndexVisibility::Invisible => (sql::INDEX_VISIBLE, t!("common.bring_back.mysql", index = index)),
    };
    let mut statement = table_statement(sql::ALTER_TABLE, schema, table);
    statement.fragment(sql::RESTORE_INDEX).schema_object(index, AdviceIdentifierQuote::Engine).fragment(visibility);
    Fix { summary, sql: Some(SuggestedSql::advice(statement.build())), cost: None }
}

fn table_statement(
    command: culprit_model::AdviceFragment,
    schema: &str,
    table: &str,
) -> culprit_model::AdviceSqlBuilder {
    let mut statement = AdviceSql::builder();
    statement.fragment(command).qualified_relation(
        &[schema, table],
        &sql::ADVICE_SYNTAX,
        PROFILE.grammar(),
        PROFILE.plan.plan_ident_keep_parts,
        AdviceIdentifierQuote::Engine,
    );
    statement
}

fn node_table(object: &str) -> &str {
    object.rsplit('.').next().unwrap_or(object).trim_matches(|character| matches!(character, '`' | '"' | '[' | ']'))
}

pub fn histogram_steps(base: &SnapshotBase, query: &str, plan: &PortablePlan) -> Vec<HistogramStep> {
    let nodes = plan.nodes();
    let tables: std::collections::BTreeSet<_> = nodes
        .iter()
        .filter_map(|node| node.object.as_deref())
        .map(|object| node_table(object).to_ascii_lowercase())
        .collect();
    let lower = query.to_ascii_lowercase().replace('`', "");
    let ordering_clauses = ["order by", "group by"]
        .iter()
        .filter_map(|clause| lower.rfind(clause).map(|start| &lower[start..]))
        .collect::<Vec<_>>();
    nodes
        .into_iter()
        .filter_map(|node| {
            let object = node_table(node.object.as_deref()?);
            let table = base.fields().tables.iter().find(|table| table.name.eq_ignore_ascii_case(object))?;
            let predicate =
                node.predicate.as_deref()?.replace('`', "").replace("TIMESTAMP'", "'").replace("DATE'", "'");
            let columns = predicate_columns(&predicate);
            let facts = node.facts();
            let ordering_columns = base
                .fields()
                .indexes
                .iter()
                .filter(|index| index.table.eq_ignore_ascii_case(object))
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
                one_table_scan: tables.len() == 1 && node.kind == NodeKind::Scan,
                has_possible_key: !facts.possible_index_names.is_empty(),
                ordering_columns,
            })
        })
        .collect()
}

pub fn declaration() -> CheckDecl {
    let mut declaration =
        CheckDecl::new(CheckId::parse("missing-histogram").expect("declared check ID"), Category::Maintenance);
    declaration.refine_role = Some(FindingRole::MissingHistogram);
    static ENGINES: &[culprit_model::EngineId] = &[crate::ID];
    declaration.applicability = Applicability::Engines(ENGINES);
    declaration.requires = &[Requirement::Observed(|scan| scan.base().fields().histograms.is_some())];
    declaration
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(declaration);

pub struct HistogramDiagnosis {
    queries: Contributed<Vec<HistogramQuery>>,
    handle: fn(&QueryStat) -> Handle,
}

impl HistogramDiagnosis {
    pub fn bind(queries: Contributed<Vec<HistogramQuery>>, handle: fn(&QueryStat) -> Handle) -> Self {
        Self { queries, handle }
    }
}

pub struct HistogramCase {
    strategy: HistogramStrategy,
    table: String,
    schema: String,
    columns: Vec<String>,
    guess: f64,
    severity: Severity,
    impact: Option<QueryImpact>,
    handles: Vec<Handle>,
}

impl Diagnosis for HistogramDiagnosis {
    type Case<'s> = HistogramCase;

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
            .map(|case| {
                let subject_key = format!("{}.{}", case.schema, case.table);
                let subject = Subject { kind: SubjectKind::Table, name: subject_key.clone() };
                let facts = FindingFacts {
                    focuses_plan_view: true,
                    histogram_columns: case.columns.clone(),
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
                            value: MetricValue::Text(case.columns.join(", ")),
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
                let handles =
                    case.queries.iter().map(|query| (self.handle)(&workload.queries[query.position])).collect();
                let case = HistogramCase {
                    strategy: case.histogram_strategy,
                    table: case.table,
                    schema: case.schema,
                    columns: case.columns,
                    guess: case.guess,
                    severity: case.severity,
                    impact: case.impact,
                    handles,
                };
                Decision {
                    case,
                    subject_key,
                    subject,
                    evidence,
                    facts,
                    rate_basis: Default::default(),
                    tense: Default::default(),
                }
            })
            .collect())
    }

    fn verdict(&self, case: &HistogramCase) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: case.severity,
            confidence: Confidence::High,
            actionability: Default::default(),
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &HistogramCase) -> Words {
        let profile = wording.profile();
        let name = profile.product(&wording.server().product).map_or_else(|| profile.label(), |product| product.label);
        words(case, name)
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
            index.table.eq_ignore_ascii_case(&step.table)
                && index.key_names().first().is_some_and(|key| key.eq_ignore_ascii_case(column))
        })
    }

    fn has_histogram(histograms: &[ColumnHistogram], table: &str, column: &str) -> bool {
        histograms.iter().any(|histogram| {
            histogram.table.eq_ignore_ascii_case(table) && histogram.column.eq_ignore_ascii_case(column)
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
    for query in queries.into_iter().take(20) {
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
                        && !HistogramCatalog::has_histogram(histograms, &step.table, column)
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

fn words(case: &HistogramCase, engine: &str) -> Words {
    let HistogramCase { schema, table, columns, guess, handles, strategy: histogram_strategy, .. } = case;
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
    words.summary = match (histogram_strategy, handles.as_slice()) {
        (HistogramStrategy::AnalyzePersistent, [one]) => t!(
            "check.missing_histogram.summary.mariadb_one",
            handle = capitalize(&one.words()),
            table = table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.0}")
        ),
        (HistogramStrategy::AnalyzePersistent, _) => t!(
            "check.missing_histogram.summary.mariadb_many",
            count = handles.len().to_string(),
            table = table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.0}")
        ),
        (HistogramStrategy::AnalyzeUpdateHistogram, [one]) => t!(
            "check.missing_histogram.summary.mysql_one",
            handle = capitalize(&one.words()),
            table = table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.2}")
        ),
        (HistogramStrategy::AnalyzeUpdateHistogram, _) => t!(
            "check.missing_histogram.summary.mysql_many",
            count = handles.len().to_string(),
            table = table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.2}")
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
        statement.schema_object(column, AdviceIdentifierQuote::Engine);
    }
    statement.fragment(end);
    SuggestedSql::advice(statement.build())
}
