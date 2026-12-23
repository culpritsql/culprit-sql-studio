//! Group admitted plan observations by problem and target and grade their measured workload impact.

use culprit_check_kit::evidence::requirements::{QueryMeasure, Requirement};
use std::sync::LazyLock;

use std::cell::OnceCell;
use std::collections::HashMap;

use crate::table_catalog::TableCatalogIndex;
use culprit_model::catalog::TableStat;
use culprit_model::dialect::GrammarProfile;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, OptInCheck, Scan, ScoreBasis,
    Verdict, Wording, Words,
    engine_policy::AnalysisPolicies,
    evidence::{severity_for_amount, severity_for_share, severity_for_workload_time},
    plan_rule_labels::InsightRole,
    share_score,
    statement_handle::Handle,
    workload_finding::{QueryImpact, number, query_impact},
};
use culprit_model::finding::{
    Category, Confidence, ElapsedTimeExplanation, FindingCause, FindingFacts, FindingRole, NothingToCheck, QueryRef,
    Subject, SubjectKind, WorkloadDependency,
};
use culprit_model::plan::{PlanInsight, PlanKind, PortablePlan};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{Capability, CheckId, EngineOwners, EngineRefusal, Fix, Result, Severity, Unit, format, key, t};
use culprit_model::{Engine, EngineId, i18n};

/// Queries below this share of database time aren't worth a finding, however odd their plan.
pub const MIN_SHARE: f64 = 0.01;

pub fn material_plan_share<P, C, V, W>(
    workload: &culprit_model::workload::Workload<P, C, V, W>,
    query: &culprit_model::workload::QueryStat<P, C, V, W>,
) -> bool {
    workload.statement_share(query).min(1.0) >= MIN_SHARE
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PlanInsightReading {
    owner: EngineId,
    position: usize,
    insight: PlanInsight,
    label: i18n::CatalogKey<'static>,
    plan_share: Option<f64>,
    step: Option<u32>,
    object: Option<String>,
    relation: Option<culprit_model::PlanRelationName>,
    cause: Option<FindingCause>,
    table_gone: bool,
    actual: bool,
    weighed: bool,
}

impl PlanInsightReading {
    /// Resolve evidence against the scan owner before requesting catalog qualification.
    /// The projected owner is checked again by Scan::contribution when reopened.
    pub fn from_plan(
        owner: Engine,
        policies: &AnalysisPolicies,
        position: usize,
        plan: &PortablePlan,
        qualify: impl FnOnce() -> Vec<(PlanInsight, Option<f64>)>,
    ) -> impl Iterator<Item = Self> {
        let observations = if plan.engine == owner.id() { qualify() } else { Vec::new() };
        let policy = policies.plan_for_engine(owner);
        let nodes = OnceCell::new();
        let weighed = OnceCell::new();
        observations.into_iter().filter_map(move |(insight, plan_share)| {
            let rule = policy.insight(&insight.rule)?;
            let cause = match rule.role {
                InsightRole::Covered => return None,
                InsightRole::Cause(cause) => Some(cause),
                InsightRole::Standalone | InsightRole::TimedRoot | InsightRole::KeyLookup => None,
            };
            let whole_plan = insight.fixed_weight || rule.role == InsightRole::TimedRoot;
            let step = insight.nodes.first().copied().filter(|id| *id != plan.root.id || !whole_plan);
            let node = step.and_then(|id| nodes.get_or_init(|| plan.nodes()).iter().copied().find(|n| n.id == id));
            let relation = match cause {
                Some(FindingCause::IndexRequest) => insight
                    .index_hint
                    .as_ref()
                    .filter(|hint| plan.index_hints.contains(hint))
                    .and_then(|hint| hint.target.as_ref())
                    .filter(|target| target.schema.is_some()),
                Some(FindingCause::AutomaticIndex) => {
                    node.and_then(|n| n.automatic_index_target().map(|(target, _)| target))
                }
                Some(FindingCause::PredicateRewrite) => node.and_then(|n| n.advice_relation(owner.plan_policy().plan)),
                _ => None,
            }
            .cloned();
            let object = node.and_then(|node| node.object.clone());
            let table_gone = culprit_plans::insights::table_gone(plan, &insight).is_some();
            Some(Self {
                owner: plan.engine.clone(),
                position,
                insight,
                label: rule.label,
                plan_share,
                step,
                object,
                relation,
                cause,
                table_gone,
                actual: plan.kind == PlanKind::Actual,
                weighed: *weighed.get_or_init(|| plan.weighed()),
            })
        })
    }
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("plan-insights").expect("declared check ID"),
        Category::Queries,
        &[Requirement::Query(QueryMeasure::CapturedPlans)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.plan_insights.info.title"),
            description: culprit_model::t!("check.plan_insights.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn(OptInCheck::PlanInsights);
    declaration.capabilities = &[Capability::QueryPlans];
    declaration.refine_role = Some(FindingRole::PlanInsights);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::AtOwnSeverity);
    declaration
});

pub struct PlanInsightsDiagnosis {
    readings: Contributed<Vec<PlanInsightReading>>,
}

impl PlanInsightsDiagnosis {
    pub fn bind(readings: Contributed<Vec<PlanInsightReading>>) -> Self {
        Self { readings }
    }
}

pub struct InsightGroup<'s> {
    first: PlanInsightReading,
    query: &'s QueryStat,
    table: Option<&'s TableStat>,
    index_keys: Vec<String>,
    key: String,
    severity: Severity,
    references: Vec<QueryRef>,
    impact: Option<QueryImpact>,
    queries: usize,
}

impl PlanInsightReading {
    /// Index decisions must follow the selected request, even when one
    /// operator has several optimizer hints for the same table.
    fn request_keys(&self) -> Vec<String> {
        if self.cause == Some(FindingCause::IndexRequest)
            && let Some(hint) = &self.insight.index_hint
        {
            return hint.equality.iter().chain(&hint.inequality).map(ToString::to_string).collect();
        }
        Vec::new()
    }

    fn observed_target<'a>(
        &self,
        tables: &'a [TableStat],
        names: &OnceCell<TableCatalogIndex>,
        database: &str,
        grammar: &GrammarProfile,
    ) -> Option<(&'a TableStat, String)> {
        let target = self.relation.as_ref()?;
        let names = names.get_or_init(|| TableCatalogIndex::build(tables, grammar));
        let position = names.plan_relation(database, target, grammar)?;
        let table = tables.get(position)?;
        let key = grammar.render_identifier(&table.name).ok()?;
        let unqualified =
            self.cause == Some(FindingCause::AutomaticIndex) && names.unique_table_name(&table.name, grammar);
        let key = if unqualified { key } else { format!("{}.{key}", grammar.render_identifier(&table.schema).ok()?) };
        Some((table, key))
    }
}

impl Diagnosis for PlanInsightsDiagnosis {
    type Case<'s> = InsightGroup<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let readings = scan.contribution(&self.readings)?;
        let Some(workload) = scan.base().fields().workload.as_ref() else {
            return if readings.is_empty() { Ok(Vec::new()) } else { Err(EngineRefusal::InvalidSource.into()) };
        };
        let mut groups: Vec<InsightGroup<'_>> = Vec::new();
        let mut variants = HashMap::<String, Vec<usize>>::new();
        let grammar = scan.engine().grammar();
        let names = OnceCell::new();
        for reading in readings {
            let query = workload.queries.get(reading.position).ok_or(EngineRefusal::InvalidSource)?;
            let share = workload.statement_share(query).min(1.0);
            let unweighed = reading.cause == Some(FindingCause::AutomaticIndex);
            if !material_plan_share(workload, query) || (reading.insight.severity == Severity::Low && !unweighed) {
                continue;
            }
            let observed =
                reading.observed_target(&scan.base().fields().tables, &names, &scan.server().database, grammar);
            let (table, target) = match observed {
                Some((table, target)) => (Some(table), target),
                None if matches!(
                    reading.cause,
                    Some(FindingCause::AutomaticIndex | FindingCause::IndexRequest | FindingCause::PredicateRewrite)
                ) =>
                {
                    (None, format!("query-{}", query.id))
                }
                None => (
                    None,
                    reading
                        .object
                        .as_deref()
                        .map(str::to_ascii_lowercase)
                        .unwrap_or_else(|| format!("query-{}", query.id)),
                ),
            };
            let key = format!("{}:{target}", reading.insight.rule);
            let index_keys = reading.request_keys();
            let reference = QueryRef { id: query.id.clone(), plan_node: reading.step, note: None };
            let positions = variants.entry(key.clone()).or_default();
            if let Some(position) =
                positions.iter().copied().find(|position| groups[*position].index_keys == index_keys)
            {
                let group = &mut groups[position];
                if !group.references.iter().any(|other| other.id == query.id) {
                    group.references.push(reference);
                }
            } else {
                let by_share = match severity_for_share(share) {
                    Severity::Low => Severity::Medium,
                    _ => Severity::High,
                };
                let cap = by_share.min(amount_severity(workload, query, share));
                let severity = if unweighed { cap.min(Severity::Medium) } else { reading.insight.severity.min(cap) };
                positions.push(groups.len());
                groups.push(InsightGroup {
                    first: reading.clone(),
                    query,
                    table,
                    index_keys,
                    key,
                    severity,
                    references: vec![reference],
                    impact: None,
                    queries: 0,
                });
            }
        }
        Ok(groups
            .into_iter()
            .map(|mut group| {
                if variants.get(&group.key).is_some_and(|positions| positions.len() > 1) {
                    let keys: Vec<_> = group
                        .index_keys
                        .iter()
                        .map(|key| culprit_model::plan::format_plan_ident_for_grammar(key, grammar))
                        .collect();
                    group.key = culprit_check_kit::index_columns_subject_key(&group.key, &keys);
                }
                let queries: Vec<_> =
                    group.references.iter().filter_map(|reference| workload.query(&reference.id)).collect();
                group.queries = queries.len();
                group.impact = query_impact(workload, &queries);
                decision(group)
            })
            .collect())
    }

    fn verdict(&self, case: &InsightGroup<'_>) -> Verdict {
        Verdict {
            severity: case.severity,
            confidence: if case.first.actual { Confidence::High } else { Confidence::Medium },
            category: Category::Queries,
            actionability: Default::default(),
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &InsightGroup<'_>) -> Words {
        words(case, wording.query_handle_of(case.query), i18n::t(case.first.label, &[]))
    }
}

culprit_check_kit::diagnose!(PlanInsightsDiagnosis);

fn amount_severity(workload: &Workload, query: &QueryStat, share: f64) -> Severity {
    if let Some(scans) = workload.scans_of(query) {
        severity_for_amount(scans.per_day(scans.workload_time_ms) * share)
    } else {
        let total = share * workload.total_time_ms;
        severity_for_workload_time(Some(workload), workload.rate_per_day_of(query, total), total, 1.0)
    }
}

fn metrics(case: &InsightGroup<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = Vec::new();
    if let Some(impact) = &case.impact {
        let share = impact.share;
        metrics.push(number(key!("common.metric.share_of_db_time"), share, Unit::Ratio));
        if case.queries > 1 {
            metrics.push(number(key!("common.metric.queries_affected"), case.queries as f64, Unit::Count));
        }
    }
    if let Some(share) = case.first.plan_share {
        metrics.push(number(key!("check.plan_insights.metric.plan_share"), share, Unit::Ratio));
    }
    metrics.push(number(key!("common.metric.average_duration"), case.query.mean_time_ms, Unit::Ms));
    metrics
}

fn decision(case: InsightGroup<'_>) -> Decision<InsightGroup<'_>> {
    let subject = match (case.table, &case.first.object) {
        (Some(table), _) => Subject { kind: SubjectKind::Table, name: table.qualified() },
        (_, Some(name)) => Subject { kind: SubjectKind::Table, name: name.clone() },
        _ => Subject { kind: SubjectKind::Query, name: case.query.id.clone() },
    };
    let impact = case.impact.as_ref().map_or_else(ImpactEvidence::default, |impact| ImpactEvidence {
        score: ScoreBasis::Explicit(share_score(impact.share)),
        db_time_share: Some(impact.share),
        time_ms_per_day: impact.per_day_ms,
    });
    Decision {
        subject_key: case.key.clone(),
        subject,
        evidence: Evidence { impact, metrics: metrics(&case), queries: case.references.clone(), ..Default::default() },
        facts: FindingFacts {
            cause: case.first.cause,
            catalog_refs: case.table.into_iter().map(Into::into).collect(),
            index_keys: case.index_keys.clone(),
            workload_dependency: Some(WorkloadDependency::CurrentStatements),
            nothing_to_check: case.first.table_gone.then_some(NothingToCheck::Gone),
            ..Default::default()
        },
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(case: &InsightGroup<'_>, handle: Handle, label: String) -> Words {
    let insight = &case.first.insight;
    let mut summary =
        vec![insight.detail.to_string(), t!("check.plan_insights.summary.seen_in", query = handle.words())];
    let mut words = Words {
        title: insight.title.to_string(),
        metric_labels: metrics(case)
            .iter()
            .filter_map(|metric| metric.key.as_ref())
            .map(|key| culprit_model::i18n::t(key.as_str(), &[]))
            .collect(),
        query_notes: case.references.iter().map(|_| Some(label.clone())).collect(),
        fix: Some(Fix {
            summary: insight.fix.to_string(),
            sql: insight.fix_sql.clone().map(culprit_model::SuggestedSql::advice),
            cost: None,
        }),
        verify: vec![insight.verify.to_string(), t!("check.plan_insights.verify.rescan")],
        ..Words::default()
    };
    if let Some(impact) = &case.impact {
        let share = impact.share;
        words.impact_label_key = key!("support.impact.share").into();
        words.impact_label = format::database_time_share(share);
        if case.queries > 1 {
            summary.push(t!(
                "check.plan_insights.summary.shared",
                count = format::digits(case.queries.to_string()),
                share = format::percent(share)
            ));
        }
    }
    words.summary = summary.join(" ");
    if !case.first.actual && case.first.weighed {
        words.caveats.push(t!("check.plan_insights.caveat.estimated"));
    }
    words
}

#[cfg(test)]
mod tests;
