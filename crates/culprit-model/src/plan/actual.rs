//! Portable measurements from a normalized plan tree.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{PlanKind, PlanNode, PortablePlan};

/// Runtime counters an operator reports beyond rows, executions and time. Every field is optional: engines report
/// different subsets (Postgres has buffers but no CPU per operator, MySQL has neither).
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct NodeRuntime {
    pub cpu_ms: Option<f64>,
    /// Pages (SQL Server) or buffers (Postgres) read, from memory or disk.
    pub logical_reads: Option<f64>,
    /// The part of `logical_reads` that had to come from disk.
    pub physical_reads: Option<f64>,
    /// Rows each worker produced for parallel operators; uneven numbers mean one worker did most of the work.
    pub thread_rows: Vec<f64>,
    /// Pages written to and read back from tempdb / temp files: the operator ran out of memory.
    pub spill_pages: Option<f64>,
}

impl NodeRuntime {
    pub fn is_empty(&self) -> bool {
        self == &NodeRuntime::default()
    }
}

/// SQL Server batch-mode operators report their own time; row-mode operators (and every Postgres and MySQL operator)
/// report time including their inputs.
fn batch_mode(node: &PlanNode) -> bool {
    let facts = node.facts();
    matches!(
        facts.actual_execution_mode.as_ref().or(facts.estimated_execution_mode.as_ref()),
        Some(super::PlanExecutionMode::Batch)
    )
}

/// Each operator's own time from reported times that may include inputs (row mode), exclude them (batch mode), or be
/// missing (SQL Server doesn't time Compute Scalar): an operator without a time counts as the sum of its inputs.
pub fn own_times(root: &PlanNode, time: &dyn Fn(&PlanNode) -> Option<f64>) -> std::collections::HashMap<u32, f64> {
    fn visit(
        node: &PlanNode,
        time: &dyn Fn(&PlanNode) -> Option<f64>,
        out: &mut std::collections::HashMap<u32, f64>,
    ) -> f64 {
        let inputs: f64 = node.children.iter().map(|c| visit(c, time, out)).sum();
        match time(node) {
            Some(t) if batch_mode(node) => {
                out.insert(node.id, t);
                t + inputs
            }
            Some(t) => {
                out.insert(node.id, (t - inputs).max(0.0));
                t.max(inputs)
            }
            None => {
                out.insert(node.id, 0.0);
                inputs
            }
        }
    }
    let mut out = std::collections::HashMap::new();
    visit(root, time, &mut out);
    out
}

/// Milliseconds each operator spent on its own work in an actual plan (its time minus its inputs' time), when the plan
/// carries per-operator timing for most operators. `None` for estimated plans and for actual plans that only kept row
/// counts (SQL Server's last actual plan).
pub fn self_times(plan: &PortablePlan) -> Option<std::collections::HashMap<u32, f64>> {
    if plan.kind != PlanKind::Actual {
        return None;
    }
    let nodes = plan.nodes();
    let timed = nodes.iter().filter(|n| n.act_time_ms.is_some()).count();
    if timed == 0 || timed * 2 < nodes.len() {
        return None;
    }
    let times = own_times(&plan.root, &|n| n.act_time_ms);
    let total: f64 = nodes.iter().filter_map(|n| times.get(&n.id)).sum();
    (total.is_finite() && total > 0.0).then_some(times)
}

/// The headline numbers of an actual plan, for the CLI and agents.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActualSummary {
    pub triggers: Vec<TriggerTiming>,
    pub elapsed_ms: Option<f64>,
    pub cpu_ms: Option<f64>,
    /// The part of `elapsed_ms` and of `cpu_ms` that the statement spent in scalar functions, where the engine says it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub udf_elapsed_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub udf_cpu_ms: Option<f64>,
    pub logical_reads: Option<f64>,
    pub physical_reads: Option<f64>,
    pub rows: Option<f64>,
    pub memory_granted_kb: Option<f64>,
    pub memory_used_kb: Option<f64>,
    pub spilled: bool,
    /// The operator that spent the most time of its own, and that time.
    pub slowest_node: Option<u32>,
    pub slowest_ms: Option<f64>,
    /// The operator whose row count was furthest from the estimate (×, signed like `PlanNode::misestimate`).
    pub worst_estimate_node: Option<u32>,
    pub worst_estimate: Option<f64>,
    pub timed: bool,
    pub operator_time_ms: Option<f64>,
    pub spill_pages: Option<f64>,
    pub skew: Option<WorkerSkew>,
    /// When the last completed run started. The rows can come from a newer run that hasn't completed: SQL Server
    /// sometimes keeps the plan of a run that is still going or was stopped.
    pub last_run_at: Option<String>,
    pub workers: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WorkerSkew {
    pub node: u32,
    pub busiest: f64,
    pub threads: usize,
}

/// A descriptive actual-run callout; detector urgency additionally weighs the amount and shape of work.
pub fn worker_skew(plan: &PortablePlan) -> Option<WorkerSkew> {
    let mut found: Option<WorkerSkew> = None;
    for node in plan.nodes() {
        let Some(runtime) = &node.runtime else { continue };
        let rows = &runtime.thread_rows;
        if rows.len() < 2 || rows.iter().any(|v| !v.is_finite() || *v < 0.0) {
            continue;
        }
        let total: f64 = rows.iter().sum();
        if !total.is_finite() || total < 10_000.0 {
            continue;
        }
        let busiest = rows.iter().copied().fold(0.0, f64::max) / total;
        if busiest >= 0.5 && busiest > 1.8 / rows.len() as f64 && found.as_ref().is_none_or(|old| busiest > old.busiest)
        {
            found = Some(WorkerSkew { node: node.id, busiest, threads: rows.len() });
        }
    }
    found
}

pub fn actual_summary_for(plan: &PortablePlan, triggers: impl FnOnce() -> Vec<TriggerTiming>) -> Option<ActualSummary> {
    if plan.kind != PlanKind::Actual {
        return None;
    }
    let nodes = plan.nodes();
    let facts = plan.facts();
    let sum = |f: &dyn Fn(&PlanNode) -> Option<f64>| {
        let values: Vec<f64> = nodes.iter().filter_map(|n| f(n)).filter(|v| v.is_finite() && *v >= 0.0).collect();
        (!values.is_empty()).then(|| values.iter().sum::<f64>()).filter(|v| v.is_finite())
    };
    let own = self_times(plan);
    // Tree order makes ties deterministic, matching the operator the UI opens rather than HashMap iteration.
    let slowest = own.as_ref().and_then(|times| {
        nodes.iter().filter_map(|n| times.get(&n.id).map(|ms| (n.id, *ms))).fold(
            None,
            |best: Option<(u32, f64)>, current| {
                if best.is_some_and(|b| b.1 >= current.1) { best } else { Some(current) }
            },
        )
    });
    let known = |value: Option<f64>| value.filter(|v| v.is_finite() && *v >= 0.0 && (*v != 0.0 || own.is_some()));
    // Misestimates by the rule behind the Misestimate warning (`PlanNode::misestimates`): an operator a Limit stopped
    // early read fewer rows than its estimate for a full run, which is no misestimate. A bad estimate repeats in every
    // operator above the one where it starts; report where it starts (the deepest operator within a factor of two of
    // the worst), since that is what a fix has to reach.
    let found: std::collections::HashMap<u32, f64> = plan.root.misestimates().into_iter().collect();
    let factor = |n: &PlanNode| found.get(&n.id).copied();
    let largest = found.values().map(|f| f.abs()).fold(0.0, f64::max);
    fn origin(n: &PlanNode, at_least: f64, factor: &dyn Fn(&PlanNode) -> Option<f64>) -> Option<(u32, f64)> {
        n.children
            .iter()
            .find_map(|c| origin(c, at_least, factor))
            .or_else(|| factor(n).filter(|f| f.abs() >= at_least).map(|f| (n.id, f)))
    }
    let worst = (!found.is_empty()).then(|| origin(&plan.root, largest / 2.0, &factor)).flatten();
    Some(ActualSummary {
        triggers: triggers(),
        elapsed_ms: known(facts.elapsed_ms.or(plan.root.act_time_ms)),
        cpu_ms: known(facts.cpu_ms.or_else(|| sum(&|n| n.runtime.as_ref().and_then(|r| r.cpu_ms)))),
        udf_elapsed_ms: known(facts.udf_elapsed_ms),
        udf_cpu_ms: known(facts.udf_cpu_ms),
        logical_reads: sum(&|n| n.runtime.as_ref().and_then(|r| r.logical_reads)),
        physical_reads: sum(&|n| n.runtime.as_ref().and_then(|r| r.physical_reads)),
        rows: plan.root.act_rows,
        memory_granted_kb: facts.memory_granted_kb,
        memory_used_kb: facts.memory_max_used_kb,
        spilled: plan.has_warning(crate::plan::PlanWarning::Spill)
            || nodes.iter().any(|n| n.runtime.as_ref().and_then(|r| r.spill_pages).is_some_and(|p| p > 0.0)),
        slowest_node: slowest.map(|s| s.0),
        slowest_ms: slowest.map(|s| s.1),
        worst_estimate_node: worst.map(|w| w.0),
        worst_estimate: worst.map(|w| w.1),
        timed: own.is_some(),
        operator_time_ms: own.as_ref().map(|times| nodes.iter().filter_map(|n| times.get(&n.id)).sum()),
        spill_pages: sum(&|n| n.runtime.as_ref().and_then(|r| r.spill_pages)),
        skew: worker_skew(plan),
        last_run_at: facts.last_run_at.as_ref().map(|instant| instant.as_str().to_owned()),
        workers: facts.used_threads.map(f64::from),
    })
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct TriggerTiming {
    pub name: String,
    pub relation: Option<String>,
    pub time_ms: f64,
    pub calls: Option<f64>,
}

pub fn trigger_timings_for(plan: &PortablePlan, supported: bool) -> Vec<TriggerTiming> {
    if !supported {
        return vec![];
    }
    plan.facts()
        .trigger_timings
        .iter()
        .filter(|t| t.time_ms.is_finite() && t.time_ms >= 0.0)
        .cloned()
        .map(|mut t| {
            t.calls = t.calls.and_then(super::facts::whole);
            t
        })
        .collect()
}

#[cfg(not(culprit_browser_catalog))]
pub fn actual_summary_in<F: super::NativePlanFacts>(
    view: crate::engine_access::PlanView<'_, F>,
) -> Option<ActualSummary> {
    actual_summary_for(view.wire().portable(), || trigger_timings_in(view))
}

#[cfg(not(culprit_browser_catalog))]
pub fn trigger_timings_in<F: super::NativePlanFacts>(
    view: crate::engine_access::PlanView<'_, F>,
) -> Vec<TriggerTiming> {
    trigger_timings_for(view.wire().portable(), view.policy().supports_plan_trigger_timings())
}
