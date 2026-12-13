//! A replacement that did more work than a proven earlier plan for the same query.
use crate::workload_advice::{QueryStorePolicy, native::ScopeManagement};
use std::{collections::BTreeSet, sync::LazyLock};

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, ImpactEvidence, MetricEvidence, MetricValue, Scan, ScoreBasis, Tense, Verdict,
    Wording, Words, evidence::Requirement, statement_handle::Handle,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, FindingPlanChange, FindingRole, NothingToCheck, PlanTimelineWording, QueryRef,
    SubjectKind,
};
use culprit_model::{EngineRefusal, Fix, Result, Severity, SnapshotBase, Unit, format, key, t};

use super::{PlanCommand, QueryStoreScope, decision, declaration, metric, verdict};
use crate::plan_replacement::{PlanRun, plan_span};

pub const ID: &str = "plan-regression";
pub const PLAN_MIN_RUNS: f64 = 5.0;
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    declaration(
        ID,
        FindingRole::PlanRegression,
        &[Requirement::Observed(|scan| {
            scan.base().fields().workload.as_ref().is_some_and(|workload| {
                !workload.queries.is_empty()
                    && workload.queries.iter().all(|query| {
                        let plans = query.workload_plans();
                        plans.len() >= 2
                            && plans.iter().all(|p| {
                                p.executions >= PLAN_MIN_RUNS
                                    && p.mean_time_ms.is_finite()
                                    && plan_span(PlanRun {
                                        executions: p.executions,
                                        cpu_time_ms: p.cpu_time_ms,
                                        logical_reads: p.logical_reads,
                                        first_seen: p.first_seen.as_deref(),
                                        last_seen: p.last_seen.as_deref(),
                                        is_forced: p.is_forced,
                                        mean_time_ms: p.mean_time_ms,
                                    })
                                    .is_some()
                            })
                    })
            })
        })],
    )
});

#[derive(Clone, Copy)]
pub struct Plan<'a> {
    pub id: &'a str,
    pub mean_time_ms: f64,
    pub executions: f64,
    pub first_seen: Option<&'a str>,
    pub last_seen: Option<&'a str>,
}

/// The host supplies shared workload measurements and qualified catalog answers from the same scan.
pub struct Measurement<'a> {
    pub query: &'a str,
    pub handle: Handle,
    pub best: Plan<'a>,
    pub latest: Plan<'a>,
    pub share: f64,
    pub latest_share: f64,
    pub wasted_share: f64,
    pub graded_amount: Severity,
    pub end: Option<f64>,
    pub stopped: bool,
    pub gone: Option<String>,
}

#[derive(Clone)]
pub struct Regression<'a> {
    query: &'a str,
    handle: Handle,
    best: Plan<'a>,
    latest: Plan<'a>,
    share: f64,
    factor: f64,
    wasted: f64,
    wasted_per_day: Option<f64>,
    score_share: f64,
    severity: Severity,
    stopped: bool,
    gone: Option<String>,
    correcting: bool,
    manage: Option<QueryStoreScope>,
}

pub struct PlanRegression<'a> {
    base: &'a SnapshotBase,
    measurements: Vec<Measurement<'a>>,
}

impl<'a> PlanRegression<'a> {
    pub fn bind(base: &'a SnapshotBase, measurements: Vec<Measurement<'a>>) -> Self {
        let mut queries = BTreeSet::new();
        let measurements = measurements.into_iter().filter(|row| queries.insert(row.query)).collect();
        Self { base, measurements }
    }
    pub fn baseline(&self, query: &str, change: &FindingPlanChange) -> Option<(f64, &str)> {
        let row = self.measurements.iter().find(|row| row.query == query)?;
        if row.best.id != change.from || row.latest.id != change.to {
            return None;
        }
        Some((row.best.mean_time_ms, row.latest.last_seen?))
    }
}

impl<'a> Diagnosis for PlanRegression<'a> {
    type Case<'s> = Regression<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        if scan.engine().id() != culprit_mssql_portable::ID || !std::ptr::eq(scan.base(), self.base) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let correcting = scan.automatic_plan_correction() == Some(true);
        let manage = self.base.fields().workload.as_ref().and_then(|workload| {
            let scope = match &workload.population {
                Some(population) => QueryStoreScope::ReplicaGroup { id: population.id.clone() },
                None => QueryStoreScope::Local,
            };
            scope.can_manage(self.base.fields(), Some(workload)).then_some(scope)
        });
        Ok(self
            .measurements
            .iter()
            .filter_map(|input| evaluate(input, correcting, manage.as_ref()))
            .map(finding)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            actionability: if case.gone.is_some() { Actionability::History } else { Default::default() },
            ..verdict(Category::Queries, case.severity, Confidence::High)
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(PlanRegression<'_>);

fn evaluate<'a>(input: &Measurement<'a>, correcting: bool, manage: Option<&QueryStoreScope>) -> Option<Regression<'a>> {
    if input.wasted_share < 0.01 && input.latest_share < 0.03 {
        return None;
    }
    let factor = input.latest.mean_time_ms / input.best.mean_time_ms.max(0.001);
    let wasted = (input.latest.mean_time_ms - input.best.mean_time_ms) * input.latest.executions;
    let since = input.latest.first_seen.and_then(format::epoch_seconds);
    let until = if input.stopped { input.latest.last_seen.and_then(format::epoch_seconds) } else { input.end };
    let wasted_per_day = match (since, until) {
        (Some(since), Some(until)) if (until - since) / 3600.0 >= culprit_model::workload::PER_DAY_MIN_HOURS => {
            Some(wasted * 86_400.0 / (until - since))
        }
        _ => None,
    };
    let amount = input.graded_amount;
    let mut severity = if input.latest_share >= 0.15 {
        Severity::High
    } else if input.latest_share >= 0.03 {
        Severity::Medium
    } else {
        Severity::Low
    }
    .min(amount);
    if factor >= 3.0 && input.wasted_share >= 0.05 {
        severity = severity.max(Severity::Medium.min(amount));
    }
    Some(Regression {
        query: input.query,
        handle: input.handle.clone(),
        best: input.best,
        latest: input.latest,
        share: input.share,
        factor,
        wasted,
        wasted_per_day,
        score_share: input.latest_share.max(input.wasted_share),
        severity,
        stopped: input.stopped,
        gone: input.gone.clone(),
        correcting,
        manage: manage.cloned(),
    })
}

impl Regression<'_> {
    fn plan_change(&self) -> FindingPlanChange {
        FindingPlanChange { from: self.best.id.into(), to: self.latest.id.into() }
    }
}

fn finding(case: Regression<'_>) -> Decision<Regression<'_>> {
    let query = case.query;
    let mut decided = decision(case, query, SubjectKind::Query, query);
    let case = &decided.case;
    decided.facts.focuses_plan_view = true;
    if case.gone.is_none() && case.manage.as_ref().is_some_and(|scope| scope.can_target_plan(query, case.best.id)) {
        decided.facts.fix_kind = Some(culprit_model::finding::FixActionKind::PinPlan);
    }
    decided.facts.plan_change = Some(case.plan_change());
    if case.gone.is_some() {
        decided.facts.nothing_to_check = Some(NothingToCheck::UntilItReturns);
        decided.tense = Tense::Historical;
    }
    decided.evidence.impact = ImpactEvidence {
        score: ScoreBasis::DatabaseTimeShare(case.score_share),
        db_time_share: Some(case.share),
        time_ms_per_day: case.wasted_per_day,
    };
    decided.evidence.queries = vec![QueryRef { id: query.into(), plan_node: None, note: None }];
    let extra = case.wasted_per_day.map_or_else(
        || metric(key!("common.metric.extra_time"), case.wasted, Unit::Ms),
        |per_day| metric(key!("common.metric.extra_time_per_day"), per_day, Unit::Ms),
    );
    decided.evidence.metrics = vec![
        metric(key!("common.metric.fast_plan"), case.best.mean_time_ms, Unit::Ms),
        MetricEvidence { key: None, value: MetricValue::Number { value: case.latest.mean_time_ms, unit: Unit::Ms } },
        extra,
    ];
    decided
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

fn words(regression: &Regression<'_>) -> Words {
    let (q, best) = (regression.query, regression.best);
    let slow = if regression.stopped || regression.gone.is_some() {
        t!("check.plan_regression.metric.last_plan")
    } else {
        t!("check.plan_regression.metric.current_plan")
    };
    let extra = if regression.wasted_per_day.is_some() {
        t!("common.metric.extra_time_per_day")
    } else {
        t!("common.metric.extra_time")
    };
    let mut f = Words { metric_labels: vec![t!("common.metric.fast_plan"), slow, extra], ..Default::default() };
    let factor = format::factor(regression.factor);
    f.impact_label = t!("common.impact.times_slower", factor = factor.clone());
    f.title = t!("check.plan_regression.title", query = capitalize(&regression.handle.words()), factor = factor);
    f.summary = plan_change_sentence(regression, None);
    f.plan_timeline = Some(PlanTimelineWording {
        query: q.into(),
        change: regression.plan_change(),
        single_query: plan_change_sentence(regression, Some(false)),
        named_query: plan_change_sentence(regression, Some(true)),
    });
    // A plan forced onto a table that is gone can't apply: there is nothing to force.
    if let Some(gone) = &regression.gone {
        f.fix = Some(Fix {
            summary: t!("check.plan_regression.fix.table_gone", table = gone, plan = best.id),
            sql: None,
            cost: None,
        });
        f.verify = vec![t!("check.plan_regression.verify.table_gone")];
        return f;
    }
    // Where SQL Server corrects regressions itself, the fix says what it does and what forcing by hand adds.
    let mut fix = vec![t!("check.plan_regression.fix.force")];
    if regression.correcting {
        fix.push(t!("check.tuning_advice.hand_forcing_note"));
        fix.push(t!("check.plan_regression.fix.not_forced_yet", plan = best.id));
    }
    f.fix = Some(Fix {
        summary: fix.join(" "),
        sql: regression
            .manage
            .as_ref()
            .and_then(|scope| scope.force_command(PlanCommand::Force, q, best.id))
            .map(culprit_model::SuggestedSql::advice),
        cost: None,
    });
    f.verify = vec![t!("check.plan_regression.verify.force")];
    f.caveats.push(t!("check.plan_regression.caveat.force_failure"));
    if regression.manage.is_none() {
        f.caveats.push(t!("common.query_store.primary_configuration"));
    }
    f
}

/// The plan change, as its own finding says it, or (`told_elsewhere`) as a finding that takes it in says it: of "this
/// query", or (`Some(named)`) naming it where that finding is about several.
fn plan_change_sentence(regression: &Regression<'_>, told_elsewhere: Option<bool>) -> String {
    let (q, best, latest) = (regression.query, regression.best, regression.latest);
    let when = |at: Option<&str>| at.map(format::short_when).unwrap_or_default();
    let (fast, fast_ms, until) = (best.id, format::duration(best.mean_time_ms), when(best.last_seen));
    let (slow, slow_ms, runs) = (latest.id, format::duration(latest.mean_time_ms), format::count(latest.executions));
    let named = if told_elsewhere == Some(true) { "yes" } else { "no" };
    match (regression.stopped, latest.first_seen, latest.last_seen) {
        // A statement that stopped ran the slow plan for a while, not "since".
        (true, Some(first), Some(last)) => {
            let span = format::span_when(first, last);
            match told_elsewhere {
                None => t!(
                    "check.plan_regression.summary.stopped",
                    fast = fast,
                    fast_ms = fast_ms,
                    until = until,
                    slow = slow,
                    slow_ms = slow_ms,
                    span = span,
                    runs = runs
                ),
                Some(_) => t!(
                    "check.plan_regression.timeline.stopped",
                    named = named,
                    query = q,
                    fast = fast,
                    fast_ms = fast_ms,
                    until = until,
                    slow = slow,
                    slow_ms = slow_ms,
                    span = span,
                    runs = runs
                ),
            }
        }
        _ => {
            let since = when(latest.first_seen);
            match told_elsewhere {
                None => t!(
                    "check.plan_regression.summary.running",
                    fast = fast,
                    fast_ms = fast_ms,
                    until = until,
                    slow = slow,
                    slow_ms = slow_ms,
                    since = since,
                    runs = runs
                ),
                Some(_) => t!(
                    "check.plan_regression.timeline.running",
                    named = named,
                    query = q,
                    fast = fast,
                    fast_ms = fast_ms,
                    until = until,
                    slow = slow,
                    slow_ms = slow_ms,
                    since = since,
                    runs = runs
                ),
            }
        }
    }
}
