//! Name the statements that keep needing more memory than SQL Server reserved for them, and so write to tempdb.

use crate::{
    MssqlCheck,
    memory_grant::MIN_RECORDED_EXECUTIONS,
    plan_cache::runtime::{
        CachedRuntimeMetric, CachedStatementContext, CachedStatementRuntime,
        read::{CachedRuntimeRead, RuntimeSample},
    },
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording, Words,
    WorstCases,
    evidence::{SPILL_MATTERS_BYTES, requirements::Requirement},
    workload_finding::number,
};
use culprit_model::{
    EngineOwners, Fix, Result, SectionProvenance, Severity, Unit,
    finding::{
        Actionability, Category, Confidence, FindingFacts, QueryRef, Subject, SubjectKind, VerificationBasis,
        WorkloadDependency,
    },
    format, key,
    plan::DefinitionPayload,
    t,
    workload::QueryStat,
};
use culprit_mssql_portable::reports::statements::RowName;
use culprit_protocol::{
    captured_snapshot::history::{HistorySource, definitions::QueryDefinitionEvidence},
    query_definitions::{DefinitionSource, QueryDefinition},
};
use std::{collections::BTreeMap, sync::LazyLock};

const BYTES_PER_PAGE: u64 = 8 * 1024;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::QuerySpills,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[
            Requirement::Source(CACHED_RUNTIME_READ_SOURCE),
            Requirement::Incomplete(key!("evidence.query_spills_cached")),
        ],
        || culprit_check_kit::CheckText {
            title: t!("check.query_spills.info.title"),
            description: t!("check.query_spills.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration
});

/// One statement, with every plan that the cache holds for it.
#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
struct SpillingStatement<'a> {
    /// The query hash. A statement without one goes by its place in the cache.
    name: String,
    text: Option<&'a str>,
    runs: u64,
    pages: u64,
    most_pages: u64,
}

impl SpillingStatement<'_> {
    fn matters(&self) -> bool {
        self.runs >= MIN_RECORDED_EXECUTIONS
            && u128::from(self.pages) * u128::from(BYTES_PER_PAGE)
                >= u128::from(SPILL_MATTERS_BYTES) * u128::from(self.runs)
    }

    fn bytes_a_run(&self) -> f64 {
        bytes(self.pages) / self.runs as f64
    }

    /// The scan's own query with this hash, which has its text and its cost.
    fn query<'s>(&self, scan: &Scan<'s>) -> Option<&'s QueryStat> {
        scan.application_queries().map(|(_, query)| query).find(|query| {
            let hash = query.native_identity.as_ref().and_then(|identity| identity.qualifiers.get("query_hash"));
            hash.is_some_and(|hash| statement_name(hash) == self.name)
        })
    }
}

fn bytes(pages: u64) -> f64 {
    pages as f64 * BYTES_PER_PAGE as f64
}

/// Query Store and the plan cache write one hash in two ways.
fn statement_name(query_hash: &str) -> String {
    format!("0x{}", query_hash.trim_start_matches("0x").to_ascii_uppercase())
}

/// The application's statement that an entry of the cache belongs to.
pub(crate) fn statement_of(entry: &CachedStatementRuntime) -> Option<String> {
    let context = &entry.context;
    if context.origin.excludes_application_work() {
        return None;
    }
    context
        .query_hash
        .as_deref()
        .map(statement_name)
        .or_else(|| context.identity.row_name().ok().map(RowName::into_text))
}

/// A version that doesn't count spills can't say that there were none.
pub(crate) fn counts_every_spill<Source, Row: RuntimeSample>(read: &CachedRuntimeRead<Source, Row>) -> bool {
    let mut entries = read.observations.iter().filter_map(RuntimeSample::cached_runtime);
    entries.all(|entry| !entry.measured() || entry.counters.contains_key(&CachedRuntimeMetric::SpilledPages))
}

/// The texts of the statements that a finding will name.
pub(crate) fn texts<Source, Row: RuntimeSample, Saved>(
    read: &CachedRuntimeRead<Source, Row>,
    saved: QueryDefinitionEvidence<'_, Saved>,
) -> Result<BTreeMap<String, DefinitionPayload>>
where
    Saved: HistorySource<Record: for<'a> From<&'a QueryDefinition>> + DefinitionSource,
{
    saved.checked_scope()?;
    let named = statements(read);
    let mut texts = BTreeMap::new();
    for QueryDefinition { identity, sql, .. } in saved.rows.iter().map(|row| row.definition) {
        let Some(name) = identity.qualifiers.get("query_hash").map(|hash| statement_name(hash)) else { continue };
        if matches!(sql, DefinitionPayload::Available { .. })
            && named.get(&name).is_some_and(SpillingStatement::matters)
        {
            texts.entry(name).or_insert_with(|| sql.clone());
        }
    }
    Ok(texts)
}

fn statements<Source, Row: RuntimeSample>(
    read: &CachedRuntimeRead<Source, Row>,
) -> BTreeMap<String, SpillingStatement<'_>> {
    let mut statements = BTreeMap::<String, SpillingStatement<'_>>::new();
    for entry in read.observations.iter().filter_map(RuntimeSample::cached_runtime) {
        let pages = entry.counters.get(&CachedRuntimeMetric::SpilledPages);
        let (Some(name), Some(runs), Some(pages)) = (statement_of(entry), entry.executions, pages) else { continue };
        let text = read.statements.get(&name).and_then(|sql| match sql {
            DefinitionPayload::Available { text, .. } => Some(text.as_str()),
            DefinitionPayload::Unavailable { .. } => None,
        });
        let statement = statements.entry(name).or_insert_with_key(|name| SpillingStatement {
            name: name.clone(),
            text,
            runs: 0,
            pages: 0,
            most_pages: 0,
        });
        statement.runs = statement.runs.saturating_add(runs.get());
        statement.pages = statement.pages.saturating_add(pages.total.get());
        statement.most_pages = statement.most_pages.max(pages.maximum.get());
    }
    statements
}

/// The statements that a finding names, the one that wrote most to tempdb first.
fn worst_first<Source, Row: RuntimeSample>(read: &CachedRuntimeRead<Source, Row>) -> Vec<SpillingStatement<'_>> {
    let mut found: Vec<_> = statements(read).into_values().filter(SpillingStatement::matters).collect();
    found.sort_by(|left, right| right.pages.cmp(&left.pages).then_with(|| left.name.cmp(&right.name)));
    found
}

/// Where the cache holds the statements that a finding names, the one that wrote most to tempdb first. A statement with
/// several plans goes by the one that wrote most.
pub fn spilling_statements<Source, Row: RuntimeSample>(
    read: &CachedRuntimeRead<Source, Row>,
) -> Vec<&CachedStatementContext> {
    let entries: Vec<_> = read.observations.iter().filter_map(RuntimeSample::cached_runtime).collect();
    let pages = |entry: &CachedStatementRuntime| {
        entry.counters.get(&CachedRuntimeMetric::SpilledPages).map(|pages| pages.total.get())
    };
    let worst_plan = |statement: SpillingStatement<'_>| {
        let plans = entries.iter().filter(|entry| statement_of(entry).as_ref() == Some(&statement.name));
        plans.max_by_key(|entry| pages(entry)).map(|entry| &entry.context)
    };
    worst_first(read).into_iter().filter_map(worst_plan).collect()
}

pub struct QuerySpillsDiagnosis<'a>(Contributed<Vec<SpillingStatement<'a>>>);

impl<'a> QuerySpillsDiagnosis<'a> {
    pub fn bind<Source, Row: RuntimeSample>(
        origin: SectionProvenance,
        read: Option<&'a CachedRuntimeRead<Source, Row>>,
    ) -> Self {
        Self(Contributed::new(origin, read.map(worst_first).unwrap_or_default()))
    }
}

pub struct RepeatedSpill<'a, 's> {
    statement: SpillingStatement<'a>,
    query: Option<&'s QueryStat>,
}

impl<'a> Diagnosis for QuerySpillsDiagnosis<'a> {
    type Case<'s> = RepeatedSpill<'a, 's>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(5))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let found = scan.contribution(&self.0)?.iter().map(|statement| {
            let query = statement.query(scan);
            let shown = query.map_or_else(|| statement.name.clone(), |query| query.id.clone());
            Decision {
                subject_key: statement.name.clone(),
                subject: Subject { kind: SubjectKind::Query, name: shown },
                evidence: Evidence {
                    metrics: vec![
                        number(key!("check.query_spills.metric.each"), statement.bytes_a_run(), Unit::Bytes),
                        number(key!("check.query_spills.metric.most"), bytes(statement.most_pages), Unit::Bytes),
                        number(key!("check.query_spills.metric.total"), bytes(statement.pages), Unit::Bytes),
                        number(key!("check.query_spills.metric.runs"), statement.runs as f64, Unit::Count),
                    ],
                    queries: query
                        .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
                        .into_iter()
                        .collect(),
                    verification_basis: VerificationBasis::CounterChange,
                    ..Default::default()
                },
                facts: FindingFacts {
                    workload_dependency: Some(WorkloadDependency::Independent),
                    ..Default::default()
                },
                tense: Tense::Historical,
                rate_basis: Default::default(),
                case: RepeatedSpill { statement: statement.clone(), query },
            }
        });
        Ok(found.collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Queries,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: Actionability::Information,
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let RepeatedSpill { statement, query } = case;
        let handle = query
            .map(|query| wording.query_handle_of(query))
            .or_else(|| statement.text.map(|text| wording.statement_handle_of(text)));
        let named = match handle {
            Some(handle) => handle.leading_words(),
            None => t!("check.query_spills.by_hash", hash = format::name(&statement.name)),
        };
        Words {
            title: t!("check.query_spills.title", query = named, size = format::bytes(statement.bytes_a_run())),
            summary: t!(
                "check.query_spills.summary",
                count = format::count(statement.runs as f64),
                size = format::bytes(bytes(statement.pages)),
                most = format::bytes(bytes(statement.most_pages))
            ),
            fix: Some(Fix { summary: t!("check.query_spills.fix"), sql: None, cost: None }),
            verify: vec![t!("check.query_spills.verify")],
            caveats: vec![t!("check.query_spills.limit.time")],
            impact_label_key: key!("check.query_spills.impact").into(),
            impact_label: t!("check.query_spills.impact"),
            metric_labels: vec![
                t!("check.query_spills.metric.each"),
                t!("check.query_spills.metric.most"),
                t!("check.query_spills.metric.total"),
                t!("check.query_spills.metric.runs"),
            ],
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(QuerySpillsDiagnosis<'_>);

#[cfg(test)]
mod tests;
