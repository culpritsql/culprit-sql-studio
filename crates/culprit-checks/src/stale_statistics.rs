//! Portable statistics findings from qualified catalog counts and admitted plan/workload witnesses.

use crate::indexes::filter_groups::ScanCatalog;
use culprit_check_kit::predicate_columns::predicate_columns;
use culprit_check_kit::statement_handle::TableTarget;
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue,
    Scan, ScoreBasis, Verdict, Wording, Words, evidence::Requirement, severity_score, statistics::StaleStatistics,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, FindingCause, FindingRole, QueryRef, Subject, SubjectKind,
};
use culprit_model::plan::{NodeKind, PortablePlan};
use culprit_model::{
    Capability, CheckId, EngineOwners, FindingFacts, Fix, MetricKey, Result, Severity, Unit, format, key, t,
};

/// Link a compilation only to a fully qualified catalog observation.
/// An absent database is insufficient even when the table happens to be unambiguous.
pub fn references_statistic<'a>(
    catalog: &impl ScanCatalog,
    plan: &PortablePlan,
    target: &TableTarget,
    names: &[String],
    mut captured: impl Iterator<Item = (&'a culprit_model::PlanRelationName, &'a culprit_model::SqlIdent)>,
) -> bool {
    captured.any(|(relation, name)| {
        relation.catalog.is_some()
            && target.matches_relation(relation)
            && names.iter().any(|observed| observed == name.as_str())
    }) && !only_unique_lookups(catalog, plan, target)
}

/// Only a full equality seek on a proven unique key has a cardinality independent
/// of the named statistic. An absent, disabled or disputed definition proves nothing.
fn only_unique_lookups(catalog: &impl ScanCatalog, plan: &PortablePlan, target: &TableTarget) -> bool {
    let (schema, table) = target.schema_table();
    let mut accesses = plan
        .nodes()
        .into_iter()
        .filter(|node| node.names.relation.as_ref().is_some_and(|relation| target.matches_relation(relation)))
        .peekable();
    accesses.peek().is_some()
        && accesses.all(|node| {
            if node.kind != NodeKind::Seek {
                return false;
            }
            let Some(name) = &node.names.index else { return false };
            let Some(definition) = catalog.named_index(schema, table, name.as_str()) else { return false };
            let index = definition.index;
            if !index.is_unique || index.is_disabled || index.columns.is_empty() {
                return false;
            }
            let equality = predicate_columns(node.seek_predicate.as_deref().unwrap_or_default()).equality;
            index.key_names().iter().all(|key| equality.iter().any(|column| column.eq_ignore_ascii_case(key)))
        })
}

pub const CHANGES_SINCE_UPDATE: &str = key!("check.stale_stats.metric.changes");
const MAX_TABLES: usize = 8;

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StatisticsReading {
    pub statistic: StaleStatistics,
    /// Statements with a captured compilation that names the statistic.
    pub referencing_queries: Vec<String>,
    /// Material reads that could benefit from a refresh.
    pub heavy_reads: bool,
}

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StatisticsEvidence {
    pub automatic_updates: bool,
    pub readings: Vec<StatisticsReading>,
}

pub struct StaleStatsDiagnosis {
    evidence: Contributed<StatisticsEvidence>,
    declaration: CheckDecl,
}

impl StaleStatsDiagnosis {
    pub fn bind(id: CheckId, evidence: Contributed<StatisticsEvidence>) -> Self {
        Self { evidence, declaration: declaration(id) }
    }
}

pub fn declaration(id: CheckId) -> CheckDecl {
    let mut declaration = CheckDecl::new(id, Category::Maintenance);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().stale_stats);
    declaration.capabilities = &[Capability::Statistics];
    // No complete native statistics source is present in the portable scan.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration.refine_role = Some(FindingRole::StaleStats);
    declaration
}

fn change_ratio(statistic: &StaleStatistics) -> f64 {
    statistic.modifications / statistic.rows.max(1.0)
}

pub fn highest_change_ratios(mut candidates: Vec<StaleStatistics>) -> impl Iterator<Item = StaleStatistics> {
    candidates.sort_by(|a, b| change_ratio(b).total_cmp(&change_ratio(a)));
    candidates.into_iter().take(MAX_TABLES)
}

pub struct StaleTable {
    observed: StatisticsReading,
    auto_update: bool,
    ratio: f64,
}

impl Diagnosis for StaleStatsDiagnosis {
    type Case<'s> = StaleTable;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let evidence = scan.contribution(&self.evidence)?;
        evidence
            .readings
            .iter()
            .cloned()
            .map(|observed| {
                let ratio = change_ratio(&observed.statistic);
                decision(StaleTable { observed, auto_update: evidence.automatic_updates, ratio })
            })
            .collect()
    }

    fn verdict(&self, case: &StaleTable) -> Verdict {
        judge(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &StaleTable) -> Words {
        words(wording, case)
    }
}

culprit_check_kit::diagnose!(StaleStatsDiagnosis);

fn number(key: &str, value: f64, unit: Unit) -> Result<MetricEvidence> {
    Ok(MetricEvidence { key: Some(MetricKey::parse(key)?), value: MetricValue::Number { value, unit } })
}

fn decision(case: StaleTable) -> Result<Decision<StaleTable>> {
    let s = &case.observed.statistic;
    let table_name = format!("{}.{}", s.schema, s.table);
    let mut facts = FindingFacts { cause: Some(FindingCause::TableStatistics), ..Default::default() };
    facts
        .catalog_refs
        .push(culprit_model::finding::CatalogObjectRef::Table { schema: s.schema.clone(), table: s.table.clone() });
    let names = if s.names.is_empty() { std::slice::from_ref(&s.table) } else { &s.names };
    for name in names {
        facts.catalog_refs.push(culprit_model::finding::CatalogObjectRef::Statistics {
            schema: s.schema.clone(),
            table: s.table.clone(),
            name: name.clone(),
        });
    }
    let mut metrics = vec![
        number(CHANGES_SINCE_UPDATE, s.modifications, Unit::Count)?,
        number(key!("check.stale_stats.metric.rows"), s.rows, Unit::Rows)?,
    ];
    if !s.names.is_empty() {
        metrics.push(number(key!("check.stale_stats.metric.statistics"), 0.0, Unit::Text)?);
    }
    let queries = case
        .observed
        .referencing_queries
        .iter()
        .cloned()
        .map(|id| QueryRef { id, plan_node: None, note: None })
        .collect();
    let score = severity_score(judge(&case).severity) + case.ratio.min(2.0) * 3.0;
    Ok(Decision {
        subject_key: table_name.clone(),
        subject: Subject { kind: SubjectKind::Table, name: table_name },
        evidence: Evidence {
            impact: ImpactEvidence { score: ScoreBasis::Explicit(score), ..Default::default() },
            metrics,
            queries,
            verification_basis: culprit_model::finding::VerificationBasis::Rescan,
            ..Default::default()
        },
        facts,
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
        case,
    })
}

fn judge(case: &StaleTable) -> Verdict {
    Verdict {
        severity: if case.observed.heavy_reads && case.ratio >= 0.5 { Severity::Medium } else { Severity::Low },
        actionability: if case.auto_update { Actionability::Information } else { Actionability::OptionalImprovement },
        confidence: Confidence::Medium,
        category: Category::Maintenance,
    }
}

fn words(wording: &Wording<'_>, case: &StaleTable) -> Words {
    let s = &case.observed.statistic;
    let table_name = format!("{}.{}", s.schema, s.table);
    // The modification counter counts changes (a row updated twice is two), not rows.
    let changes = format::count(s.modifications);
    let title = if case.auto_update {
        t!("check.stale_stats.title.recorded", table = &s.table, changes = &changes)
    } else {
        t!(
            "check.stale_stats.title.stale",
            table = &s.table,
            changes = &changes,
            share = format::percent(case.ratio.min(9.99))
        )
    };
    let mut summary = vec![t!(
        "check.stale_stats.summary.changes",
        changes = &changes,
        table = &table_name,
        rows = format::count(s.rows),
        since = since_updated(s)
    )];
    summary.push(if case.auto_update {
        t!("check.stale_stats.summary.auto_update")
    } else {
        t!("check.stale_stats.summary.estimates")
    });
    if case.observed.heavy_reads {
        summary.push(t!("check.stale_stats.summary.heavy_reads"));
    }

    let mut metric_labels = vec![t!("check.stale_stats.metric.changes"), t!("check.stale_stats.metric.rows")];
    let mut metric_texts = vec![None; metric_labels.len()];
    if !s.names.is_empty() {
        metric_labels.push(t!("check.stale_stats.metric.statistics"));
        metric_texts.push(Some(format::list(&s.names)));
    }
    let fix = if case.auto_update {
        Fix { summary: t!("check.stale_stats.fix.auto_update"), sql: None, cost: None }
    } else {
        wording
            .profile()
            .refresh_statistics(culprit_model::AdviceRelation::Qualified { schema: &s.schema, table: &s.table })
    };
    Words {
        title,
        summary: summary.join(" "),
        impact_label: t!("check.stale_stats.impact", changes = &changes),
        caveats: if case.auto_update { vec![t!("check.stale_stats.caveat.auto_update")] } else { Vec::new() },
        metric_labels,
        metric_texts,
        fix: Some(fix),
        verify: vec![if case.auto_update {
            t!("check.stale_stats.verify.auto_update")
        } else {
            t!("check.stale_stats.verify.estimates", table = &s.table)
        }],
        ..Default::default()
    }
}

/// Since when the changes were counted: the count and the date said together are one statistic's, the most changed
/// one, with the others' beside it.
fn since_updated(s: &StaleStatistics) -> String {
    let date = |at: &Option<String>| at.as_deref().map(|iso| iso.get(..10).unwrap_or(iso).to_owned());
    match s.each.as_slice() {
        [] | [_] => match date(&s.last_updated) {
            Some(date) => t!("check.stale_stats.since.table_on", date = date),
            None => t!("check.stale_stats.since.table"),
        },
        [(name, _, at), (other, n, other_at)] => {
            let count = format::count(*n);
            match (date(at), date(other_at)) {
                (Some(date), Some(other_date)) => t!(
                    "check.stale_stats.since.two_both_on",
                    name = name,
                    date = date,
                    count = count,
                    other = other,
                    other_date = other_date
                ),
                (Some(date), None) => {
                    t!("check.stale_stats.since.two_first_on", name = name, date = date, count = count, other = other)
                }
                (None, Some(other_date)) => t!(
                    "check.stale_stats.since.two_other_on",
                    name = name,
                    count = count,
                    other = other,
                    other_date = other_date
                ),
                (None, None) => t!("check.stale_stats.since.two", name = name, count = count, other = other),
            }
        }
        [(name, _, at), rest @ ..] => match date(at) {
            Some(date) => {
                t!("check.stale_stats.since.many_on", name = name, date = date, others = rest.len().to_string())
            }
            None => t!("check.stale_stats.since.many", name = name, others = rest.len().to_string()),
        },
    }
}
