//! Query relationships come from recorded statement and plan identities, independently of their description.

use culprit_check_kit::statement_handle::app_queries_with_profile;
use culprit_check_kit::workload_finding::slow_log_only;
use culprit_model::WorkloadKind;
use culprit_model::finding::{FindingPlanChange, FindingRole, FindingRuntimeVariation};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::refinement::RefinementDecision;
use culprit_model::workload::{DistributionPopulation, QueryStat, Spread};

use crate::regression::regression_timeline_message_with;

use super::{
    RefinableFinding, RefineContext, RefinePlan, RefinePlanVariant, RefineTable, append_summary_message,
    extend_metrics_from, merge,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    PlanStory,
    ScanRegression,
    RunSpread,
}

impl Policy {
    pub fn id(self) -> &'static str {
        match self {
            Self::PlanStory => "one-plan-story",
            Self::ScanRegression => "scan-carries-regression",
            Self::RunSpread => "one-run-spread",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::PlanStory => "one plan story per query",
            Self::ScanRegression => "a scan that came with a plan change carries the regression",
            Self::RunSpread => "one finding for a statement whose runs swing",
        }
    }
}

enum Action {
    Timeline,
    Scan(ReadChange),
    /// The percentiles of the same runs.
    Percentiles,
}

struct Decision {
    from: usize,
    into: usize,
    action: Action,
}

struct ReadChange {
    from: String,
    to: String,
    before: f64,
    after: f64,
}

impl ReadChange {
    fn recorded<P, C, V: RefinePlanVariant, W>(q: &QueryStat<P, C, V, W>, change: &FindingPlanChange) -> Option<Self> {
        if change.from == change.to || q.plan_id.as_deref().is_some_and(|id| id != change.to) {
            return None;
        }
        let per_run = |id: &str| {
            let p = q.workload_plans().iter().find(|p| p.id() == id)?;
            let reads = p.logical_reads()?;
            let executions = p.executions();
            (executions.is_finite() && executions > 0.0 && reads.is_finite() && reads >= 0.0)
                .then_some(reads / executions)
        };
        let (before, after) = (per_run(&change.from)?, per_run(&change.to)?);
        (after > before * 2.0).then(|| Self { from: change.from.clone(), to: change.to.clone(), before, after })
    }

    fn message(&self, history: bool) -> Message {
        culprit_model::message!(
            "refine.queries.scan_came_with_plan_change",
            from = &self.from,
            before = MessageValue::Count(self.before),
            to = &self.to,
            history = if history { "yes" } else { "no" },
            after = MessageValue::Count(self.after)
        )
    }
}

fn single<F: RefinableFinding>(f: &F) -> Option<&str> {
    match f.finding().queries.as_slice() {
        [r] => Some(&r.id),
        _ => None,
    }
}

/// Native histograms can have a different reset or sampling period even when their counts coincide.
/// Only a single distribution over the runs in the log can explain the same deviation.
fn same_recorded_runs<P, C, V, W>(source: Option<WorkloadKind>, query: &QueryStat<P, C, V, W>) -> bool {
    if !matches!(source, Some(WorkloadKind::SlowLog | WorkloadKind::QueryLog)) {
        return false;
    }
    let Some([distribution]) = query.spread.as_ref().and_then(Spread::bounded_distributions) else { return false };
    let DistributionPopulation::CapturedSamples { sample_count } = &distribution.population else { return false };
    distribution.is_usable() && sample_count.get() as f64 == query.executions
}

fn decide<F: RefinableFinding, P: RefinePlan, C, V: RefinePlanVariant, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &[F],
) -> Option<Decision> {
    let workload = cx.snapshot.statements.workload?;
    // Timeline evidence joins the engine's recommendation before that recommendation joins a sensitivity finding.
    if matches!(policy, Policy::PlanStory) {
        if !cx.inputs.matched_tuning_population {
            return None;
        }
        for (into, rec) in findings.iter().enumerate().filter(|(_, f)| {
            let facts = f.facts();
            facts.refine_role == Some(FindingRole::TuningAdvice) && facts.recommended_plan.is_some()
        }) {
            let Some(id) = single(rec).filter(|id| cx.snapshot.statements.query(id).is_some()) else { continue };
            if let Some(from) = findings.iter().position(|f| {
                matches!(f.facts().refine_role, Some(FindingRole::Regression | FindingRole::PlanRegression))
                    && single(f) == Some(id)
            }) {
                return Some(Decision { from, into, action: Action::Timeline });
            }
        }
        return None;
    }
    for (from, f_entry) in findings.iter().enumerate() {
        let f_facts = f_entry.facts();
        let Some(q) = single(f_entry).and_then(|id| cx.snapshot.statements.query(id)) else { continue };
        match policy {
            Policy::ScanRegression
                if matches!(f_facts.refine_role, Some(FindingRole::Regression | FindingRole::PlanRegression)) =>
            {
                let Some(reads) = f_facts.plan_change.as_ref().and_then(|change| ReadChange::recorded(q, change))
                else {
                    continue;
                };
                if let Some(into) = findings.iter().position(|g| {
                    matches!(g.facts().refine_role, Some(FindingRole::FilteredScan | FindingRole::MissingIndex))
                        && g.finding().queries.iter().any(|r| r.id == q.id && r.plan_node.is_some())
                }) {
                    return Some(Decision { from, into, action: Action::Scan(reads) });
                }
            }
            // The deviation says what the slow executions cost. Give it the percentiles from the same executions.
            Policy::RunSpread
                if f_facts.refine_role == Some(FindingRole::ParameterSensitive)
                    && f_facts.runtime_variation == Some(FindingRuntimeVariation::RuntimeTail)
                    && same_recorded_runs(workload.kind(), q) =>
            {
                if let Some(into) = findings.iter().position(|g| {
                    g.facts().refine_role == Some(FindingRole::UnstableQuery) && single(g) == Some(q.id.as_str())
                }) {
                    return Some(Decision { from, into, action: Action::Percentiles });
                }
            }
            _ => {}
        }
    }
    None
}

pub fn add_metrics<F: RefinableFinding>(target: &mut F, source: &F) {
    extend_metrics_from(target, source, |m, existing| {
        m.key.is_empty() || !existing.iter().any(|metric| metric.is(&m.key))
    });
}

/// The step in the runs a regression finding (`source`) tells, as the finding that takes it in says it,
/// naming the statement where that finding is about several (`named`).
pub fn timeline<F: RefinableFinding, P: RefinePlan, C, V: RefinePlanVariant, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    source: &F,
    named: bool,
) -> Option<String> {
    timeline_message(cx, source, named).map(|message| message.render())
}

/// Typed catalog-message form of [`timeline`].
pub fn timeline_message<F: RefinableFinding, P: RefinePlan, C, V: RefinePlanVariant, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    source: &F,
    named: bool,
) -> Option<Message> {
    let query = single(source)?;
    let facts = source.facts();
    match facts.refine_role {
        Some(FindingRole::Regression) => {
            let workload = cx.snapshot.statements.workload?;
            let time_noun = culprit_model::message!(
                "queries.time_noun",
                of = if slow_log_only(Some(workload)) { "slow_log" } else { "database" }
            );
            let app_queries: Vec<&QueryStat<P, C, V, W>> =
                app_queries_with_profile(cx.snapshot.statements.queries(), cx.profile).collect();
            regression_timeline_message_with(
                workload,
                cx.snapshot.server.started_at.as_deref(),
                query,
                app_queries.into_iter(),
                time_noun,
            )
        }
        Some(FindingRole::PlanRegression) => {
            let wording = facts.plan_timeline.as_ref()?;
            if wording.query != query || facts.plan_change.as_ref() != Some(&wording.change) {
                return None;
            }
            Some(Message::from(if named { &wording.named_query } else { &wording.single_query }))
        }
        _ => None,
    }
}

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V: RefinePlanVariant, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut Vec<F>,
) -> Vec<RefinementDecision> {
    let s = &cx.snapshot;
    let mut trace = Vec::new();
    while let Some(d) = decide(policy, cx, findings) {
        trace.push(merge::trace(policy.id(), findings, d.from, d.into));
        let source = findings[d.from].clone();
        let absorption =
            matches!(d.action, Action::Scan(_)).then(|| merge::Absorption::decide(s, findings, d.into, d.from));
        if let Some(a) = &absorption {
            a.apply_state(findings);
        } else {
            let src = source.finding();
            let target = findings[d.into].finding_mut();
            target.severity = target.severity.max(src.severity);
            // The two measures of the same runs don't make them cost more.
            if !matches!(d.action, Action::Percentiles) {
                target.impact.score = target.impact.score.max(src.impact.score);
            }
            if matches!(d.action, Action::Timeline) {
                target.impact.time_ms_per_day = target.impact.time_ms_per_day.or(src.impact.time_ms_per_day);
            }
        }
        match d.action {
            Action::Timeline => {
                if let Some(sentence) = timeline_message(cx, &source, false) {
                    append_summary_message(&mut findings[d.into], sentence);
                }
                add_metrics(&mut findings[d.into], &source);
                super::extend_verify_from(&mut findings[d.into], &source, |line, existing| {
                    !existing.iter().any(|item| item == line)
                });
                let src = source.finding();
                let target = findings[d.into].finding_mut();
                // `add_metrics` brought the recipes.
                for line in &src.caveats {
                    if !target.caveats.contains(line) {
                        target.caveats.push(line.clone());
                    }
                }
            }
            Action::Percentiles => add_metrics(&mut findings[d.into], &source),
            Action::Scan(reads) => {
                let Some(q) = source.finding().queries.first().and_then(|r| s.statements.query(&r.id)) else {
                    continue;
                };
                let named = findings[d.into].finding().queries.len() > 1;
                let sentence = timeline_message(cx, &source, named);
                let history = s.statements.is_history(q);
                let mut added = Vec::new();
                if let Some(sentence) = sentence {
                    added.push(sentence);
                }
                added.push(reads.message(history));
                append_summary_message(&mut findings[d.into], Message::paragraph(added));
                add_metrics(&mut findings[d.into], &source);
            }
        }
        if let Some(a) = absorption {
            a.render(findings, None);
            a.finish(findings);
        } else {
            findings.remove(d.from);
        }
    }
    trace
}

#[cfg(test)]
mod tests;
