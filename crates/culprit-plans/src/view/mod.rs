//! One interpretation for plan renderers: Rust's timings, estimates, cost shares and explanations.
#[cfg(feature = "telemetry")]
use culprit_core::QueryStat;
use culprit_core::engines::PlanView as AdmittedPlanView;
use culprit_core::{NodeKind, Plan, PlanInsightShare, PlanKind, PlanNode, PlanOperatorView, PlanView};
use std::collections::{BTreeMap, HashMap};

use crate::insights::{PlanInput, PlanInsights, PlanRunContext};

mod current_type_schema;
pub(crate) use current_type_schema::require_owner as require_showplan_fact_owner;
mod page_server_io;
pub use current_type_schema::{explain as plan_type_schema, explain_in as plan_type_schema_in};

#[derive(Clone, Copy)]
pub enum StepShare {
    EstimatedCost(f64),
    MeasuredTime { share: f64, own_ms: f64 },
}

impl StepShare {
    pub fn fraction(self) -> f64 {
        match self {
            Self::EstimatedCost(share) | Self::MeasuredTime { share, .. } => share,
        }
    }
}

/// The hottest displayed operator and the share used to select it.
pub fn hottest_step(plan: &Plan) -> Option<(&PlanNode, StepShare)> {
    hottest_step_for(plan, crate::insights::does_real_work(plan), |node| plan.step_share(node))
}

/// The hottest displayed operator and share under the admitted plan's policy.
pub fn hottest_step_in(view: AdmittedPlanView<'_>) -> Option<(&PlanNode, StepShare)> {
    let input = PlanInput::Resolved(view);
    hottest_step_for(view.wire(), input.does_real_work(), |node| input.step_share(node))
}

fn hottest_step_for(
    plan: &Plan,
    real_work: bool,
    step_share: impl FnOnce(&PlanNode) -> Option<f64>,
) -> Option<(&PlanNode, StepShare)> {
    if !real_work {
        return None;
    }
    if let Some(times) = culprit_core::self_times(plan) {
        let nodes = plan.nodes();
        let (node, ms) = hottest_timed_node(&nodes, &times)?;
        let total: f64 = nodes.iter().filter_map(|n| times.get(&n.id)).sum();
        return Some((node, StepShare::MeasuredTime { share: ms / total, own_ms: ms }));
    }
    let node = plan.hottest()?;
    Some((node, StepShare::EstimatedCost(step_share(node)?)))
}

fn hottest_timed_node<'a>(nodes: &[&'a PlanNode], times: &HashMap<u32, f64>) -> Option<(&'a PlanNode, f64)> {
    nodes
        .iter()
        .copied()
        .filter(|n| n.kind != NodeKind::Parallelism && n.act_time_ms.is_some())
        .filter_map(|n| times.get(&n.id).map(|ms| (n, *ms)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
}

/// Measurements and advice admitted by the caller for this presentation of the plan.
pub struct PlanViewContext<'a> {
    pub measurement: Option<culprit_core::plan_view::PlanMeasurementRef>,
    pub runs: Option<&'a PlanRunContext>,
    pub insights: Option<&'a PlanInsights>,
}

pub fn plan_view_standalone(plan: &Plan) -> PlanView {
    plan_view_with(plan, PlanViewContext { measurement: None, runs: None, insights: plan.insights.as_ref() })
}

#[cfg(feature = "telemetry")]
pub fn plan_view(plan: &Plan, query: Option<&QueryStat>) -> PlanView {
    with_insights(plan, query, plan.insights.as_ref())
}

#[cfg(feature = "telemetry")]
pub fn with_insights(plan: &Plan, query: Option<&QueryStat>, insights: Option<&PlanInsights>) -> PlanView {
    let measured = query.map(|query| (query, plan.engine.spec().statement_metrics().reads));
    with_prepared_insights(PlanInput::Saved(plan), measured, insights)
}

/// Transitional saved/prepared presentation. Lane callers replace it with a checked workload plan.
#[cfg(feature = "telemetry")]
#[doc(hidden)]
pub fn with_prepared_insights(
    input: PlanInput<'_>,
    measured: Option<(&QueryStat, culprit_core::engines::ReadUnit)>,
    insights: Option<&PlanInsights>,
) -> PlanView {
    let measurement = measured.map(|(query, _)| culprit_core::plan_view::PlanMeasurementRef {
        query_id: query.id.clone(),
        plan_id: query.plan_id.clone(),
    });
    let runs = measured.map(|(query, unit)| PlanRunContext::for_plan_input(input, query, unit));
    plan_view_in(input, PlanViewContext { measurement, runs: runs.as_ref(), insights })
}

/// Present a bound plan and the exact workload row to which it is attached.
#[cfg(feature = "telemetry")]
pub fn with_insights_in(view: AdmittedPlanView<'_>, workload: &crate::insights::WorkloadPlan<'_>) -> Option<PlanView> {
    if !workload.matches(view) {
        return None;
    }
    let row = workload.row();
    let measurement =
        Some(culprit_core::plan_view::PlanMeasurementRef { query_id: row.id.clone(), plan_id: row.plan_id.clone() });
    Some(plan_view_in(
        PlanInput::Resolved(view),
        PlanViewContext { measurement, runs: Some(workload.context()), insights: view.wire().insights.as_ref() },
    ))
}

pub fn plan_view_with(plan: &Plan, context: PlanViewContext<'_>) -> PlanView {
    plan_view_in(PlanInput::Saved(plan), context)
}

/// Present a standalone plan under its admitted policy.
pub fn plan_view_resolved(view: AdmittedPlanView<'_>) -> PlanView {
    plan_view_in(
        PlanInput::Resolved(view),
        PlanViewContext { measurement: None, runs: None, insights: view.wire().insights.as_ref() },
    )
}

fn plan_view_in(input: PlanInput<'_>, context: PlanViewContext<'_>) -> PlanView {
    let plan = input.wire();
    let PlanViewContext { measurement, runs, insights } = context;
    let nodes = plan.nodes();
    let weighed = plan.weighed();
    let cost_basis = if weighed { crate::plan_cost_basis(plan) } else { 1.0 };
    let states_shares = input.states_shares();
    let real_work = input.does_real_work();
    let guessed: BTreeMap<_, _> = plan.guesses().into_iter().collect();
    let uncosted: Vec<_> = input.uncosted_steps().iter().map(|n| n.id).collect();
    let actual = match input {
        PlanInput::Saved(plan) => culprit_core::actual_summary(plan),
        PlanInput::Resolved(view) => culprit_core::actual::actual_summary_in(view),
    };
    let timed_total_ms = actual.as_ref().and_then(|a| a.operator_time_ms);
    let times = timed_total_ms.and_then(|_| culprit_core::self_times(plan));
    let mut subtree = BTreeMap::new();
    fn sum(node: &PlanNode, times: &HashMap<u32, f64>, out: &mut BTreeMap<u32, (f64, bool)>) -> (f64, bool) {
        let mut total = times.get(&node.id).copied().unwrap_or(0.0);
        let mut complete = node.act_time_ms.is_some();
        for child in &node.children {
            let (value, known) = sum(child, times, out);
            total += value;
            complete &= known;
        }
        out.insert(node.id, (total, complete));
        (total, complete)
    }
    if let Some(times) = &times {
        sum(&plan.root, times, &mut subtree);
    }
    let hottest_time =
        times.as_ref().filter(|_| real_work).and_then(|times| hottest_timed_node(&nodes, times).map(|(n, _)| n.id));
    let hottest_cost = plan
        .hottest()
        .filter(|n| real_work && states_shares && !guessed.contains_key(&n.id) && n.self_cost > 0.0)
        .map(|n| n.id);
    let operators = nodes
        .iter()
        .map(|n| {
            let own_ms = times.as_ref().and_then(|t| t.get(&n.id)).copied().filter(|_| n.act_time_ms.is_some());
            let guess = guessed.get(&n.id).copied();
            let cost_share = (states_shares && n.self_cost > 0.0 && guess.is_none()).then(|| plan.cost_share(n));
            PlanOperatorView {
                id: n.id,
                page_server_io: page_server_io::explain(n),
                runs: (n.act_executions.is_some() || !n.facts().estimated_rows_unavailable).then(|| n.runs()),
                estimated_rows: (!n.facts().estimated_rows_unavailable).then(|| n.est_rows_total()),
                estimated_rows_for_runs: (!n.facts().estimated_rows_unavailable).then(|| n.est_rows_for_runs()),
                rows_out: n.act_rows.or_else(|| (!n.facts().estimated_rows_unavailable).then(|| n.est_rows_total())),
                rows_read: n.rows_read_total(),
                misestimate: n.misestimate(),
                guess,
                uncosted: uncosted.contains(&n.id),
                layout_own_share: n.self_cost / cost_basis,
                layout_subtree_share: n.subtree_cost / cost_basis,
                cost_share,
                subtree_cost_share: (states_shares && guess.is_none())
                    .then(|| (n.subtree_cost / cost_basis).clamp(0.0, 1.0)),
                own_ms,
                time_share: own_ms.zip(timed_total_ms).map(|(ms, total)| ms / total),
                subtree_time_share: subtree
                    .get(&n.id)
                    .filter(|(_, complete)| *complete)
                    .zip(timed_total_ms)
                    .map(|((ms, _), total)| ms / total),
                no_share_reason: crate::export::shares::no_share_reason_for(input, n, runs),
                finding_no_share_reason: crate::export::shares::finding_no_share_reason_for(input, n, runs),
            }
        })
        .collect();
    PlanView {
        current_type_schema: match input {
            PlanInput::Saved(plan) => plan_type_schema(plan),
            PlanInput::Resolved(view) => plan_type_schema_in(view),
        },
        kind: plan.kind,
        query: measurement,
        focus_checks: culprit_core::plan_view::PLAN_FOCUS_CHECKS.iter().map(|id| (*id).into()).collect(),
        cost_basis,
        weighed,
        states_shares,
        real_work,
        hottest_cost,
        hottest_time,
        timed_total_ms,
        cost_note: crate::export::shares::shares_note_for(input, runs),
        time_note: (times.is_some() && nodes.iter().any(|n| n.act_time_ms.is_none()))
            .then(|| culprit_core::t!("view.plan_view.time_note")),
        actual,
        nodes: operators,
        insights: insights
            .into_iter()
            .flat_map(|i| &i.items)
            .map(|i| PlanInsightShare {
                rule: i.rule.clone(),
                nodes: i.nodes.clone(),
                share: if matches!(input, PlanInput::Resolved(_))
                    && (i.nodes.is_empty() || i.nodes.iter().any(|id| !nodes.iter().any(|node| node.id == *id)))
                {
                    None
                } else {
                    crate::insights::stated_share_for(input, i)
                },
            })
            .collect(),
    }
}

pub fn present_plan_standalone(plan: &mut Plan) {
    plan.view = Some(plan_view_standalone(plan));
}

#[cfg(feature = "telemetry")]
pub fn present_plan(plan: &mut Plan, query: Option<&QueryStat>) {
    plan.view = Some(plan_view(plan, query));
}

/// In-flight rows and timing are not a completed run. Its layout uses estimated cost, with progress overlaid separately.
pub fn present_progress_plan(plan: &mut Plan) {
    plan.view = Some(plan_view_standalone(&estimated_progress_plan(plan)));
}

/// Build the estimated layout for an admitted in-flight plan. Assign it to the original plan's view.
pub fn present_progress_plan_in(view: AdmittedPlanView<'_>) -> PlanView {
    let estimated = estimated_progress_plan(view.wire());
    let view = AdmittedPlanView::open(&estimated, view.policy()).expect("progress layout preserves plan identity");
    plan_view_resolved(view)
}

fn estimated_progress_plan(plan: &Plan) -> Plan {
    let mut estimated = plan.clone();
    estimated.kind = PlanKind::Estimated;
    estimated.view = None;
    estimated
}
