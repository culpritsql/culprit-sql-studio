//! Live request progress keeps native command estimates distinct from operator extrapolation.
use crate::activity::SessionProgressContext;
use culprit_model::{
    EngineId,
    actual::{NodeProgress, NodeState, own_times},
    plan::{NativePlanFacts, PlanWire, PortablePlan},
    waits::WaitClass,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use ts_rs::TS;

/// A command estimate is native evidence. A row-based estimate can be derived only from a matching plan.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum StatementEstimate {
    OperatorRows { fraction: f64 },
    Command { fraction: f64, basis: String },
}

impl StatementEstimate {
    pub fn fraction(&self) -> f64 {
        match self {
            Self::OperatorRows { fraction } | Self::Command { fraction, .. } => *fraction,
        }
    }

    pub fn basis(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::OperatorRows { .. } => culprit_model::t!("view.progress.weighted_rows").into(),
            Self::Command { basis, .. } => basis.as_str().into(),
        }
    }
}

/// A statement that is running right now, as far along as the engine can say.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct QueryProgress<Plan, Work, PageReport> {
    pub session: String,
    pub engine: EngineId,
    pub taken_at: String,
    /// `None` means the current request was not established; only an observed idle point supplies `Some(false)`.
    pub running: Option<bool>,
    pub state: Option<String>,
    pub wait: Option<String>,
    /// What kind of waiting `wait` is, by the engine's own rules. `None` when they have no class for it.
    pub wait_class: Option<WaitClass>,
    pub wait_ms: Option<f64>,
    pub elapsed_ms: Option<f64>,
    pub cpu_ms: Option<f64>,
    pub logical_reads: Option<f64>,
    /// Source-qualified current-request lifetime count, retained exactly; never a historical average.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_server_reads: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_server_reads_report: Option<Box<PageReport>>,
    /// Rows the current request has examined.
    pub rows_examined: Option<f64>,
    pub statement: Option<String>,
    /// Optional plan for this exact statement.
    pub plan: Option<Plan>,
    /// Per-operator progress; empty when the engine doesn't report it.
    pub nodes: Vec<NodeProgress>,
    /// How far along the whole statement is, 0..1, and what that number is based on.
    pub estimate: Option<StatementEstimate>,
    /// The operator doing most of the work right now.
    pub hot_node: Option<u32>,
    /// A separately measured phase cannot stand in for whole-command progress.
    pub phase: Option<String>,
    /// How far along this phase is, 0..1 like `estimate`.
    pub phase_fraction: Option<f64>,
    pub phase_basis: Option<String>,
    /// Why the view is coarser than full per-operator progress on this engine or server, in plain language.
    pub note: Option<culprit_model::i18n::ReportText>,
    pub current_work: Option<Box<Work>>,
    pub current_work_report: Option<Box<crate::reports::current_request_work_report::CurrentRequestWorkReport>>,
    /// Independent session observations carry no request-generation or cached-plan ownership.
    pub session_context: Option<Box<SessionProgressContext>>,
    /// An opaque cache key from native request ownership, not SQL text or a session number alone. It covers everything that
    /// the server says about the request, so a reader without the originals doesn't get it.
    pub request_key: Option<String>,
}

impl<Plan, Work, PageReport> QueryProgress<Plan, Work, PageReport> {
    pub fn unobserved(session: &str, engine: EngineId, taken_at: String) -> Self {
        Self {
            session: session.to_string(),
            engine,
            taken_at,
            running: None,
            state: None,
            wait: None,
            wait_class: None,
            wait_ms: None,
            elapsed_ms: None,
            cpu_ms: None,
            logical_reads: None,
            page_server_reads: None,
            page_server_reads_report: None,
            rows_examined: None,
            statement: None,
            plan: None,
            nodes: Vec::new(),
            estimate: None,
            hot_node: None,
            phase: None,
            phase_fraction: None,
            phase_basis: None,
            note: None,
            current_work: None,
            current_work_report: None,
            session_context: None,
            request_key: None,
        }
    }
}

impl<F: NativePlanFacts, Work, PageReport> QueryProgress<PlanWire<F>, Work, PageReport> {
    /// Recompute all derived node facts on every presentation. A native command estimate
    /// takes precedence even if that execution also supplied operator counters.
    pub fn summarize_nodes(&mut self) {
        self.hot_node = None;
        if self.running != Some(true) || self.session_context.is_some() {
            self.estimate = None;
            self.nodes.clear();
            return;
        }
        if matches!(self.estimate, Some(StatementEstimate::OperatorRows { .. })) {
            self.estimate = None;
        }
        for node in &mut self.nodes {
            node.assess();
        }
        let Some(plan) = self.plan.as_ref().filter(|plan| plan.engine_id() == &self.engine) else { return };
        if self.nodes.is_empty() {
            return;
        }
        let Some(summary) = operator_summary(plan.portable(), &self.nodes) else {
            self.nodes.clear();
            return;
        };
        if self.estimate.is_none() {
            self.estimate = summary.fraction.map(|fraction| StatementEstimate::OperatorRows { fraction });
        }
        self.hot_node = summary.hot_node;
    }
}

struct OperatorSummary {
    fraction: Option<f64>,
    hot_node: Option<u32>,
}

/// Unknown work contributes no weight. Ambiguous or foreign operator ids cannot rank the work.
fn operator_summary(plan: &PortablePlan, nodes: &[NodeProgress]) -> Option<OperatorSummary> {
    const MIN_COST_SHARE: f64 = 0.001;
    const MIN_PLAN_COST: f64 = 1e-9;
    const RUNNING_LIMIT: f64 = 0.99;
    let floor = plan.total_cost.max(MIN_PLAN_COST) * MIN_COST_SHARE;
    let mut costs = HashMap::new();
    for operator in plan.nodes() {
        if costs.insert(operator.id, operator.self_cost.max(floor)).is_some() {
            return None;
        }
    }
    let (mut done, mut weight) = (0.0, 0.0);
    for node in nodes {
        let cost = costs.remove(&node.node_id)?;
        if let Some(fraction) = node.fraction {
            done += cost * fraction;
            weight += cost;
        }
    }
    let fraction =
        (weight > 0.0 && weight.is_finite() && done.is_finite()).then(|| (done / weight).clamp(0.0, RUNNING_LIMIT));
    Some(OperatorSummary { fraction, hot_node: hottest_running_node(plan, nodes) })
}

fn hottest_running_node(plan: &PortablePlan, nodes: &[NodeProgress]) -> Option<u32> {
    let elapsed: HashMap<u32, f64> =
        nodes.iter().filter_map(|n| n.elapsed_ms.or(n.cpu_ms).map(|t| (n.node_id, t))).collect();
    let own = own_times(&plan.root, &|node| elapsed.get(&node.id).copied());
    nodes
        .iter()
        .filter(|node| node.state == NodeState::Running)
        .filter_map(|node| own.get(&node.node_id).map(|time| (node.node_id, *time)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(id, _)| id)
}
