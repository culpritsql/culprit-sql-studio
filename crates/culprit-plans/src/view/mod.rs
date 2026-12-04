//! One interpretation for plan renderers: Rust's timings, estimates, cost shares and explanations.
pub use culprit_model::plan::PlanViewContext;
use culprit_model::plan::{
    NodeKind, PlanInsightShare, PlanKind, PlanNode, PlanOperatorView, PlanView, PortablePlan as Plan,
};
use std::collections::{BTreeMap, HashMap};

use crate::insights::PlanInput;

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

/// The hottest displayed operator and share under the admitted plan's policy.
pub fn hottest_step_in(view: PlanInput<'_>) -> Option<(&PlanNode, StepShare)> {
    let input = view;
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
    if let Some(times) = culprit_model::plan::self_times(plan) {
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

/// Present a standalone plan under its admitted policy.
pub fn plan_view_resolved(view: PlanInput<'_>) -> PlanView {
    plan_view_in(
        view,
        PlanViewContext { measurement: None, runs: None, insights: Some(&crate::insights::reopen_insights(view)) },
    )
}

pub fn plan_view_in(input: PlanInput<'_>, context: PlanViewContext<'_>) -> PlanView {
    let plan = input.wire();
    let PlanViewContext { measurement, runs, insights } = context;
    let nodes = plan.nodes();
    let weighed = plan.weighed();
    let cost_basis = if weighed { crate::plan_cost_basis(plan) } else { 1.0 };
    let states_shares = input.states_shares();
    let real_work = input.does_real_work();
    let guessed: BTreeMap<_, _> = plan.guesses().into_iter().collect();
    let uncosted: Vec<_> = input.uncosted_steps().iter().map(|n| n.id).collect();
    let actual = culprit_model::plan::actual_summary_for(plan, || {
        culprit_model::plan::trigger_timings_for(plan, input.policy().supports_plan_trigger_timings())
    });
    let timed_total_ms = actual.as_ref().and_then(|a| a.operator_time_ms);
    let times = timed_total_ms.and_then(|_| culprit_model::plan::self_times(plan));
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
                page_server_io: None,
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
        current_type_schema: None,
        kind: plan.kind,
        query: measurement,
        focus_checks: culprit_model::plan::PLAN_FOCUS_CHECKS.iter().map(|id| (*id).into()).collect(),
        cost_basis,
        weighed,
        states_shares,
        real_work,
        hottest_cost,
        hottest_time,
        timed_total_ms,
        cost_note: crate::export::shares::shares_note_for(input, runs),
        time_note: (times.is_some() && nodes.iter().any(|n| n.act_time_ms.is_none()))
            .then(|| culprit_model::t!("view.plan_view.time_note")),
        actual,
        nodes: operators,
        insights: insights
            .into_iter()
            .flat_map(|i| &i.items)
            .map(|i| PlanInsightShare {
                rule: i.rule.clone(),
                nodes: i.nodes.clone(),
                share: if i.nodes.is_empty() || i.nodes.iter().any(|id| !nodes.iter().any(|node| node.id == *id)) {
                    None
                } else {
                    crate::insights::stated_share_for(input, i)
                },
            })
            .collect(),
    }
}

/// Build the estimated layout for an admitted in-flight plan. Assign it to the original plan's view.
pub fn present_progress_plan_in(view: PlanInput<'_>) -> PlanView {
    let mut estimated = view.wire().clone();
    estimated.kind = PlanKind::Estimated;
    estimated.view = None;
    plan_view_resolved(PlanInput::for_policy(&estimated, view.policy()))
}

pub fn project_in<
    F: culprit_model::plan::NativePlanFacts,
    E: culprit_model::EngineOwners<culprit_model::EngineId> + 'static,
>(
    wire: &culprit_model::plan::PlanWire<F>,
    context: PlanViewContext<'_>,
    scope: crate::PlanScope<'_, F, E>,
) -> culprit_model::Result<PlanView> {
    let input = scope.open(wire)?;
    let owner = scope.registration(wire.engine_id())?;
    let regenerated = if context.insights.is_none() {
        Some(crate::insights::with_owner(wire, owner, &context, wire.insights.as_ref())?)
    } else {
        None
    };
    let context = PlanViewContext { insights: context.insights.or(regenerated.as_ref()), ..context };
    let mut view = plan_view_in(
        input,
        PlanViewContext { measurement: context.measurement.clone(), runs: context.runs, insights: context.insights },
    );
    if let Some(hooks) = owner.hooks {
        let contribution =
            culprit_model::plan::ContributionInput { plan: wire.portable(), policy: owner.policy, context: &context };
        (hooks.view)(contribution, wire.native(), &mut view)?;
    }
    Ok(view)
}
