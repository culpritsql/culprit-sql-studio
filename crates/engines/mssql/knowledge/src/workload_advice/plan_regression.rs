//! A replacement that did more work than a proven earlier plan for the same query.
use crate::MssqlCheck;
use crate::workload_advice::{QueryStorePolicy, native::ScopeManagement};
use std::{collections::BTreeSet, sync::LazyLock};

use culprit_check_kit::{
    CheckDecl, DAYS_WITH_A_REPLACED_PLAN, Decision, Diagnosis, ImpactEvidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, Tense, Verdict, Wording, Words,
    evidence::requirements::{QueryMeasure, Requirement},
    statement_handle::Handle,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, FindingPlanChange, FindingRole, NothingToCheck, PlanTimelineWording, QueryRef,
    SubjectKind,
};
use culprit_model::{EngineRefusal, Fix, Result, Severity, SnapshotBase, Unit, format, key, t};

use super::{PlanCommand, QueryStoreScope, decision, declaration, metric, verdict};
use crate::plan_replacement::replaced_plan;
use culprit_check_kit::evidence::{complete_workload, query_stopped, severity_for_recent_time};
use culprit_check_kit::index_findings::relation_target_in;
use culprit_check_kit::workload_finding::{burst_hours, severity_for_time_of};
use culprit_model::plan::NodeKind;
use culprit_model::reports::digest::PlanBaseline;
use culprit_model::workload::{PlanVariant, QueryStat, Workload};

pub const ID: &str = MssqlCheck::PlanRegression.name();
pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = declaration(
        MssqlCheck::PlanRegression,
        FindingRole::PlanRegression,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[Requirement::Query(QueryMeasure::PlanVariants)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.plan_regression.info.title"),
            description: culprit_model::t!("check.plan_regression.info.description"),
        },
    );
    decl.work = Some(culprit_model::workload::share::WorkMeasure::Elapsed);
    decl
});

#[derive(Clone)]
pub struct Regression<'a> {
    query: &'a str,
    /// The query's number, which the server's own command takes.
    native_id: &'a str,
    handle: Handle,
    best: &'a PlanVariant,
    latest: &'a PlanVariant,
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
    is_of_a_saved_hour: bool,
}

pub struct PlanRegression<'a> {
    base: &'a SnapshotBase,
    correcting: bool,
}

impl<'a> PlanRegression<'a> {
    /// `correcting` says whether the server itself goes back to the last good plan.
    pub fn bind(base: &'a SnapshotBase, correcting: bool) -> Self {
        Self { base, correcting }
    }
}

impl Diagnosis for PlanRegression<'_> {
    type Case<'s> = Regression<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        if scan.engine().id() != culprit_mssql_portable::ID || !std::ptr::eq(scan.base(), self.base) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let fields = self.base.fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let scope = match &workload.population {
            Some(population) => QueryStoreScope::ReplicaGroup { id: population.id.clone() },
            None => QueryStoreScope::Local,
        };
        let manage = scope.can_manage(fields, Some(workload)).then_some(scope);
        let complete = complete_workload(workload, &fields.sources);
        let mut queries = BTreeSet::new();
        Ok(scan
            .application_queries()
            .filter_map(|(_, query)| evaluate(scan, workload, query, complete, self.correcting, manage.as_ref()))
            .filter(|case| queries.insert(case.query))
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

fn evaluate<'a>(
    scan: &Scan<'a>,
    workload: &Workload,
    query: &'a QueryStat,
    complete: bool,
    correcting: bool,
    manage: Option<&QueryStoreScope>,
) -> Option<Regression<'a>> {
    let (best, latest) = replaced_plan(scan.plans_to_compare(query))?;
    // The plans can have run in more hours than this workload is about, and a share is one of its time.
    let now = query.workload_plans().iter().find(|plan| plan.id == latest.id)?;
    let slower_by = latest.mean_time_ms - best.mean_time_ms;
    let wasted = slower_by * latest.executions;
    let latest_share = workload.share_of(now.total_time_ms, query);
    let wasted_share = workload.share_of(slower_by * now.executions, query);
    if wasted_share < 0.01 && latest_share < 0.03 {
        return None;
    }
    let factor = latest.mean_time_ms / best.mean_time_ms.max(0.001);
    let stopped = query_stopped(workload, query, complete).is_some();
    let since = format::epoch_seconds(latest.first_seen.as_deref()?)?;
    let end = format::epoch_seconds(workload.window_end.as_deref().unwrap_or(scan.taken_at().as_str()));
    let until = if stopped { latest.last_seen.as_deref().and_then(format::epoch_seconds) } else { end };
    let wasted_per_day = until
        .filter(|until| (until - since) / 3600.0 >= culprit_model::workload::PER_DAY_MIN_HOURS)
        .map(|until| wasted * 86_400.0 / (until - since));
    let amount = match end {
        Some(end) => severity_for_recent_time(
            burst_hours(Some(workload), query, (end - since) / 3600.0),
            latest.total_time_ms,
            1.0,
        ),
        None => severity_for_time_of(Some(workload), &[query], latest.total_time_ms, 1.0),
    };
    let mut severity = if latest_share >= 0.15 {
        Severity::High
    } else if latest_share >= 0.03 {
        Severity::Medium
    } else {
        Severity::Low
    }
    .min(amount);
    if factor >= 3.0 && wasted_share >= 0.05 {
        severity = severity.max(Severity::Medium.min(amount));
    }
    Some(Regression {
        query: &query.id,
        native_id: query.native_id(),
        handle: super::handle(query),
        best,
        latest,
        share: workload.statement_share(query),
        factor,
        wasted,
        wasted_per_day,
        score_share: latest_share.max(wasted_share),
        severity,
        stopped,
        gone: missing_table(scan, query),
        correcting,
        manage: manage.cloned(),
        is_of_a_saved_hour: scan.is_of_a_saved_hour(),
    })
}

/// A missing permanent relation is meaningful only in the owner's measured database catalog.
fn missing_table(scan: &Scan<'_>, query: &QueryStat) -> Option<String> {
    let plan = query.plan.as_ref().filter(|plan| plan.engine == scan.engine().id())?;
    if scan.base().fields().tables.is_empty() {
        return None;
    }
    let profile = scan.engine().plan_policy().plan;
    plan.nodes().into_iter().filter(|n| matches!(n.kind, NodeKind::Scan | NodeKind::Seek | NodeKind::Lookup)).find_map(
        |node| {
            let (schema, table) = relation_target_in(&scan.server().database, node.advice_relation(profile)?)?;
            if table.starts_with(['#', '@']) {
                return None;
            }
            scan.base().table_match(Some(schema), table).is_none().then(|| format!("{schema}.{table}"))
        },
    )
}

impl Regression<'_> {
    fn plan_change(&self) -> FindingPlanChange {
        FindingPlanChange { from: self.best.id.clone(), to: self.latest.id.clone() }
    }
}

fn finding(case: Regression<'_>) -> Decision<Regression<'_>> {
    let query = case.query;
    let mut decided = decision(case, query, SubjectKind::Query, query);
    let case = &decided.case;
    decided.facts.focuses_plan_view = true;
    let can_force = |scope: &QueryStoreScope| scope.can_target_plan(case.native_id, case.best.native_id());
    if case.gone.is_none() && case.manage.as_ref().is_some_and(can_force) {
        decided.facts.fix_kind = Some(culprit_model::finding::FixActionKind::PinPlan);
    }
    decided.facts.plan_change = Some(case.plan_change());
    decided.facts.plan_baseline = case.latest.last_seen.as_ref().map(|observed_until| PlanBaseline {
        query: query.to_owned(),
        mean_ms: case.best.mean_time_ms,
        observed_until: observed_until.clone(),
    });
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
    f.title = t!("check.plan_regression.title", query = regression.handle.leading_words(), factor = factor);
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
            summary: t!("check.plan_regression.fix.table_gone", table = gone, plan = best.native_id()),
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
        fix.push(t!("check.plan_regression.fix.not_forced_yet", plan = best.native_id()));
    }
    f.fix = Some(Fix {
        summary: fix.join(" "),
        sql: regression
            .manage
            .as_ref()
            .and_then(|scope| scope.force_command(PlanCommand::Force, regression.native_id, best.native_id()))
            .map(culprit_model::SuggestedSql::advice),
        cost: None,
    });
    f.verify = vec![t!("check.plan_regression.verify.force")];
    f.caveats.push(t!("check.plan_regression.caveat.force_failure"));
    if regression.is_of_a_saved_hour {
        f.caveats.push(t!("check.plan_regression.caveat.saved"));
        f.caveats.extend(compared_until(best).map(|until| t!("check.plan_regression.caveat.until", until = until)));
    } else if regression.manage.is_none() {
        f.caveats.push(t!("common.query_store.primary_configuration"));
    }
    f
}

/// Until when a saved hour is compared with the plan that the slower one replaced.
fn compared_until(replaced: &PlanVariant) -> Option<String> {
    let last = format::epoch_seconds(replaced.last_seen.as_deref()?)?;
    Some(format::short_when(&format::iso_from_epoch(last + f64::from(DAYS_WITH_A_REPLACED_PLAN) * 86_400.0)))
}

/// The plan change, as its own finding says it, or (`told_elsewhere`) as a finding that takes it in says it: of "this
/// query", or (`Some(named)`) naming it where that finding is about several.
fn plan_change_sentence(regression: &Regression<'_>, told_elsewhere: Option<bool>) -> String {
    let (q, best, latest) = (regression.native_id, regression.best, regression.latest);
    let when = |at: Option<&str>| at.map(format::short_when).unwrap_or_default();
    let (fast, fast_ms, until) =
        (best.native_id(), format::duration(best.mean_time_ms), when(best.last_seen.as_deref()));
    let (slow, slow_ms, runs) =
        (latest.native_id(), format::duration(latest.mean_time_ms), format::count(latest.executions));
    let named = if told_elsewhere == Some(true) { "yes" } else { "no" };
    match (regression.stopped, latest.first_seen.as_deref(), latest.last_seen.as_deref()) {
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
            let since = when(latest.first_seen.as_deref());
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
