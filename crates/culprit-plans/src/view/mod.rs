//! One interpretation for plan renderers: Rust's timings, estimates, cost shares and explanations.
#[cfg(feature = "telemetry")]
use culprit_core::QueryStat;
use culprit_core::{NodeKind, Plan, PlanInsightShare, PlanKind, PlanNode, PlanOperatorView, PlanView};
use std::collections::{BTreeMap, HashMap};

mod current_type_schema;
mod page_server_io;
pub use current_type_schema::explain as plan_type_schema;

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
    if !crate::insights::does_real_work(plan) {
        return None;
    }
    if let Some(times) = culprit_core::self_times(plan) {
        let nodes = plan.nodes();
        let (node, ms) = hottest_timed_node(&nodes, &times)?;
        let total: f64 = nodes.iter().filter_map(|n| times.get(&n.id)).sum();
        return Some((node, StepShare::MeasuredTime { share: ms / total, own_ms: ms }));
    }
    let node = plan.hottest()?;
    Some((node, StepShare::EstimatedCost(plan.step_share(node)?)))
}

fn hottest_timed_node<'a>(nodes: &[&'a PlanNode], times: &HashMap<u32, f64>) -> Option<(&'a PlanNode, f64)> {
    nodes
        .iter()
        .copied()
        .filter(|n| n.kind != NodeKind::Parallelism && n.act_time_ms.is_some())
        .filter_map(|n| times.get(&n.id).map(|ms| (n, *ms)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
}

pub fn plan_view_standalone(plan: &Plan) -> PlanView {
    build_plan_view(
        plan,
        None,
        plan.insights.as_ref(),
        |n| crate::export::no_share_reason_standalone(plan, n),
        |n| crate::export::finding_no_share_reason_standalone(plan, n),
        || crate::export::shares_note_standalone(plan),
    )
}

#[cfg(feature = "telemetry")]
pub fn plan_view(plan: &Plan, query: Option<&QueryStat>) -> PlanView {
    with_insights(plan, query, plan.insights.as_ref())
}

#[cfg(feature = "telemetry")]
pub fn with_insights(
    plan: &Plan,
    query: Option<&QueryStat>,
    insights: Option<&crate::insights::PlanInsights>,
) -> PlanView {
    let query_ref = query
        .map(|q| culprit_core::plan_view::PlanMeasurementRef { query_id: q.id.clone(), plan_id: q.plan_id.clone() });
    build_plan_view(
        plan,
        query_ref,
        insights,
        |n| crate::export::no_share_reason(plan, n, query),
        |n| crate::export::finding_no_share_reason(plan, n, query),
        || crate::export::shares_note(plan, query),
    )
}

fn build_plan_view(
    plan: &Plan,
    query: Option<culprit_core::plan_view::PlanMeasurementRef>,
    insights: Option<&crate::insights::PlanInsights>,
    no_share: impl Fn(&PlanNode) -> Option<String>,
    finding_no_share: impl Fn(&PlanNode) -> Option<String>,
    cost_note: impl FnOnce() -> Option<String>,
) -> PlanView {
    let nodes = plan.nodes();
    let weighed = plan.weighed();
    let cost_basis = if weighed { crate::plan_cost_basis(plan) } else { 1.0 };
    let states_shares = plan.states_shares();
    let real_work = crate::insights::does_real_work(plan);
    let guessed: BTreeMap<_, _> = plan.guesses().into_iter().collect();
    let uncosted: Vec<_> = plan.uncosted_steps().iter().map(|n| n.id).collect();
    let actual = culprit_core::actual_summary(plan);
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
                no_share_reason: no_share(n),
                finding_no_share_reason: finding_no_share(n),
            }
        })
        .collect();
    PlanView {
        current_type_schema: plan_type_schema(plan),
        kind: plan.kind,
        query,
        focus_checks: culprit_core::plan_view::PLAN_FOCUS_CHECKS.iter().map(|id| (*id).into()).collect(),
        cost_basis,
        weighed,
        states_shares,
        real_work,
        hottest_cost,
        hottest_time,
        timed_total_ms,
        cost_note: cost_note(),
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
                share: crate::insights::stated_share(plan, i),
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
    let mut estimated = plan.clone();
    estimated.kind = PlanKind::Estimated;
    estimated.view = None;
    plan.view = Some(plan_view_standalone(&estimated));
}

#[cfg(all(test, feature = "telemetry"))]
fn fixture_plan() -> Plan {
    let snapshot: culprit_core::Snapshot =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap()
}
