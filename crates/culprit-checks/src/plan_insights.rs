//! Group admitted plan observations by problem and target and grade their measured workload impact.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, Scan, ScoreBasis, Verdict,
    Wording, Words,
    evidence::{severity_for_amount, severity_for_share, severity_for_workload_time},
    plan_rule_labels::{RuleLabel, label_with},
    share_score,
    statement_handle::Handle,
    workload_finding::{QueryImpact, number, query_impact},
};
use culprit_model::finding::{
    Category, Confidence, ElapsedTimeExplanation, FindingCause, FindingFacts, FindingRole, NothingToCheck, QueryRef,
    Subject, SubjectKind, WorkloadDependency,
};
use culprit_model::plan::PlanInsight;
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{Capability, CheckId, EngineOwners, EngineRefusal, Fix, Result, Severity, Unit, format, key, t};

pub const MIN_SHARE: f64 = 0.01;

pub fn material_plan_share<P, C, V, W, T>(
    workload: &culprit_model::workload::Workload<P, C, V, W, T>,
    query: &culprit_model::workload::QueryStat<P, C, V, W, T>,
) -> bool {
    workload.statement_share(query).min(1.0) >= MIN_SHARE
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PlanInsightReading {
    pub position: usize,
    pub insight: PlanInsight,
    pub plan_share: Option<f64>,
    pub step: Option<u32>,
    pub object: Option<String>,
    pub cause: Option<FindingCause>,
    pub table_gone: bool,
    pub actual: bool,
    pub weighed: bool,
}

pub struct PlanInsightsDiagnosis {
    declaration: CheckDecl,
    readings: Contributed<Vec<PlanInsightReading>>,
    handle: fn(&QueryStat) -> Handle,
    owner_rule_labels: &'static [RuleLabel],
}

impl PlanInsightsDiagnosis {
    pub fn bind(
        id: CheckId,
        readings: Contributed<Vec<PlanInsightReading>>,
        handle: fn(&QueryStat) -> Handle,
        owner_rule_labels: &'static [RuleLabel],
    ) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.applicability = Applicability::Where(|owner| owner.spec().check_support().btree_duplicate_or_fk);
        declaration.capabilities = &[Capability::QueryPlans];
        declaration.refine_role = Some(FindingRole::PlanInsights);
        declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::AtOwnSeverity);
        Self { declaration, readings, handle, owner_rule_labels }
    }
}

pub struct InsightGroup<'s> {
    first: PlanInsightReading,
    query: &'s QueryStat,
    key: String,
    severity: Severity,
    references: Vec<QueryRef>,
    impact: Option<QueryImpact>,
    queries: usize,
}

impl Diagnosis for PlanInsightsDiagnosis {
    type Case<'s> = InsightGroup<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let readings = scan.contribution(&self.readings)?;
        let Some(workload) = scan.base().fields().workload.as_ref() else {
            return if readings.is_empty() { Ok(Vec::new()) } else { Err(EngineRefusal::InvalidSource.into()) };
        };
        let mut groups: Vec<InsightGroup<'_>> = Vec::new();
        for reading in readings {
            let query = workload.queries.get(reading.position).ok_or(EngineRefusal::InvalidSource)?;
            let share = workload.statement_share(query).min(1.0);
            let unweighed = reading.cause == Some(FindingCause::AutomaticIndex);
            if !material_plan_share(workload, query) || (reading.insight.severity == Severity::Low && !unweighed) {
                continue;
            }
            let target =
                reading.object.as_deref().map(str::to_ascii_lowercase).unwrap_or_else(|| format!("query-{}", query.id));
            let key = format!("{}:{target}", reading.insight.rule);
            let reference = QueryRef { id: query.id.clone(), plan_node: reading.step, note: None };
            if let Some(group) = groups.iter_mut().find(|group| group.key == key) {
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
                groups.push(InsightGroup {
                    first: reading.clone(),
                    query,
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

    fn word(&self, _: &Wording<'_>, case: &InsightGroup<'_>) -> Words {
        words(case, (self.handle)(case.query), label_with(&case.first.insight.rule, self.owner_rule_labels))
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
    let subject = match &case.first.object {
        Some(name) => Subject { kind: SubjectKind::Table, name: name.clone() },
        None => Subject { kind: SubjectKind::Query, name: case.query.id.clone() },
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
        title: insight.title.clone(),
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
                count = case.queries.to_string(),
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
