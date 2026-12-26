//! Portable statistics findings from qualified catalog counts and admitted plan/workload witnesses.

use std::sync::LazyLock;

use crate::indexes::{AdmittedCatalog, filter_groups::ScanCatalog};
use crate::refine::admitted_query_plan;
use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_check_kit::evidence::{complete_workload, query_stopped};
use culprit_check_kit::predicate_columns::predicate_columns;
use culprit_check_kit::statement_handle::{TableTarget, first_verb};
use culprit_check_kit::workload_finding::{amount_severity_of, query_impact};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue,
    Scan, ScoreBasis, SharedCheck, Verdict, Wording, Words, WorstCases, evidence::requirements::Requirement,
    severity_score, statistics::StaleStatistics,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, FindingCause, FindingRole, QueryRef, Subject, SubjectKind,
};
use culprit_model::plan::{NodeKind, PortablePlan};
use culprit_model::{
    Capability, CheckPlans, FindingFacts, Fix, MetricKey, PlanRelationName, Result, Severity, SqlIdent, Unit, format,
    key, t,
};
use std::collections::BTreeMap;

/// Link a compilation only to a fully qualified catalog observation.
/// An absent database is insufficient even when the table happens to be unambiguous.
fn references_statistic<'a>(
    catalog: &impl ScanCatalog,
    plan: &PortablePlan,
    target: &TableTarget,
    names: &[String],
    mut captured: impl Iterator<Item = (&'a PlanRelationName, &'a SqlIdent)>,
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

/// Only the selected native compilation can supply statistic names. Positions
/// refer to the unfiltered workload and are checked before considering any row.
pub type CapturedStatistics<'a> = BTreeMap<usize, Vec<(&'a PlanRelationName, &'a SqlIdent)>>;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::StaleStatistics,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Statistics],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.stale_stats.info.title"),
            description: culprit_model::t!("check.stale_stats.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.capabilities = &[Capability::Statistics];
    declaration.refine_role = Some(FindingRole::StaleStats);
    declaration
});

pub struct StaleStatsDiagnosis<'a> {
    catalog: AdmittedCatalog<'a>,
    plans: CheckPlans<'a>,
    policies: &'a AnalysisPolicies,
    captured: Contributed<CapturedStatistics<'a>>,
}

impl<'a> StaleStatsDiagnosis<'a> {
    pub fn bind(
        catalog: AdmittedCatalog<'a>,
        plans: CheckPlans<'a>,
        policies: &'a AnalysisPolicies,
        captured: Contributed<CapturedStatistics<'a>>,
    ) -> Self {
        Self { catalog, plans, policies, captured }
    }

    /// The original compilation establishes a reference only. It cannot prove
    /// that today's plan still uses a statistic or suffers from its age.
    fn saved_references(
        &self,
        scan: &Scan<'_>,
        captured: &CapturedStatistics<'_>,
        target: &TableTarget,
        names: &[String],
    ) -> Vec<String> {
        let fields = scan.base().fields();
        let Some(workload) = &fields.workload else { return Vec::new() };
        let complete = complete_workload(workload, &fields.sources);
        captured
            .iter()
            .filter_map(|(&position, statistics)| {
                let query = &workload.queries[position];
                if query_stopped(workload, query, complete).is_some() {
                    return None;
                }
                let plan = admitted_query_plan(query, Some(self.plans))?;
                references_statistic(&self.catalog, plan, target, names, statistics.iter().copied())
                    .then(|| query.id.clone())
            })
            .collect()
    }

    fn heavy_reads(&self, scan: &Scan<'_>, target: &TableTarget) -> bool {
        let Some(workload) = scan.base().fields().workload.as_ref() else { return false };
        scan.application_queries().any(|(_, query)| {
            let Some(impact) = query_impact(workload, &[query]) else { return false };
            let material = impact.share >= crate::plan_insights::MIN_SHARE
                && amount_severity_of(Some(workload), &[query], impact.share) >= Severity::Medium;
            if !material || !matches!(first_verb(&query.text, scan.engine().grammar()), Some((_, "select"))) {
                return false;
            }
            let plan = admitted_query_plan(query, Some(self.plans));
            target.access(&query.text, plan, scan.engine().grammar()).is_some()
        })
    }
}

fn change_ratio(statistic: &StaleStatistics) -> f64 {
    statistic.modifications / statistic.rows.max(1.0)
}

fn most_changed_first(mut stale: Vec<StaleStatistics>) -> Vec<StaleStatistics> {
    stale.sort_by(|a, b| change_ratio(b).total_cmp(&change_ratio(a)));
    stale
}

pub struct StaleTable {
    statistic: StaleStatistics,
    referencing_queries: Vec<String>,
    heavy_reads: bool,
    auto_update: bool,
    ratio: f64,
}

impl Diagnosis for StaleStatsDiagnosis<'_> {
    type Case<'s> = StaleTable;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(8))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        self.catalog.require_scan(scan)?;
        let captured = scan.statement_contributions(&self.captured)?;
        let fields = scan.base().fields();
        let assessment = self.policies.assess_statistics(scan.engine(), scan.base());
        let auto_update = assessment.automatic_updates;
        most_changed_first(assessment.stale)
            .into_iter()
            .map(|statistic| {
                let target = TableTarget::from_catalog(
                    &fields.server.database,
                    &statistic.schema,
                    &statistic.table,
                    fields.tables.iter().map(|table| (table.schema.as_str(), table.name.as_str())),
                );
                let referencing_queries = if auto_update {
                    self.saved_references(scan, captured, &target, &statistic.names)
                } else {
                    Vec::new()
                };
                let heavy_reads = !auto_update && self.heavy_reads(scan, &target);
                let ratio = change_ratio(&statistic);
                decision(StaleTable { statistic, referencing_queries, heavy_reads, auto_update, ratio })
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

culprit_check_kit::diagnose!(StaleStatsDiagnosis<'_>);

fn number(key: &str, value: f64, unit: Unit) -> Result<MetricEvidence> {
    Ok(MetricEvidence { key: Some(MetricKey::parse(key)?), value: MetricValue::Number { value, unit } })
}

fn decision(case: StaleTable) -> Result<Decision<StaleTable>> {
    let s = &case.statistic;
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
    let queries =
        case.referencing_queries.iter().cloned().map(|id| QueryRef { id, plan_node: None, note: None }).collect();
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
        severity: if case.heavy_reads && case.ratio >= 0.5 && !case.statistic.threshold_assumed {
            Severity::Medium
        } else {
            Severity::Low
        },
        actionability: if case.auto_update { Actionability::Information } else { Actionability::OptionalImprovement },
        confidence: Confidence::Medium,
        category: Category::Maintenance,
    }
}

fn words(wording: &Wording<'_>, case: &StaleTable) -> Words {
    let s = &case.statistic;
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
    if case.heavy_reads {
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
    let date = |at: &Option<String>| at.as_deref().map(|iso| format::moment(iso.get(..10).unwrap_or(iso)));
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
                t!(
                    "check.stale_stats.since.many_on",
                    name = name,
                    date = date,
                    others = format::digits(rest.len().to_string())
                )
            }
            None => t!("check.stale_stats.since.many", name = name, others = format::digits(rest.len().to_string())),
        },
    }
}

#[cfg(test)]
mod tests;
