//! What actually happened when a statement ran: runtime counters on plan operators (actual plans, the last actual plan
//! SQL Server kept, live progress), and the progress of a statement that is still running.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(any(test, feature = "telemetry"))]
use crate::model::EngineId;
#[cfg(feature = "telemetry")]
use crate::plan::Plan;
#[cfg(all(test, not(feature = "telemetry")))]
use crate::plan::Plan;
#[cfg(test)]
use crate::plan::{PlanKind, PlanNode};

pub mod page_server_io;

#[cfg(feature = "telemetry")]
use culprit_model::plan::actual::own_times;
pub use culprit_model::plan::actual::{ActualSummary, NodeRuntime, TriggerTiming, WorkerSkew, self_times, worker_skew};

/// Whether an operator of a running statement has started, is producing rows, or has finished.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum NodeState {
    Pending,
    Running,
    Done,
}

/// One operator of a running statement, so far.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NodeProgress {
    pub node_id: u32,
    pub state: NodeState,
    /// Rows produced so far, across executions and threads.
    pub rows: f64,
    /// Rows the optimizer expected in total; `rows / est_rows` is how far along the operator is, when the estimate holds.
    pub est_rows: f64,
    pub elapsed_ms: Option<f64>,
    pub cpu_ms: Option<f64>,
    pub logical_reads: Option<f64>,
}

impl NodeProgress {
    /// 0..1 when the estimate holds; `None` before the operator starts producing rows against a zero estimate.
    pub fn fraction(&self) -> Option<f64> {
        match self.state {
            NodeState::Done => Some(1.0),
            NodeState::Pending => Some(0.0),
            NodeState::Running if self.est_rows >= 1.0 => Some((self.rows / self.est_rows).min(0.99)),
            NodeState::Running => None,
        }
    }
}

/// A statement that is running right now, as far along as the engine can say.
#[cfg(feature = "telemetry")]
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct QueryProgress {
    pub session: String,
    pub engine: EngineId,
    pub taken_at: String,
    /// `None` means the current request was not established; only an observed idle point supplies `Some(false)`.
    pub running: Option<bool>,
    pub state: Option<String>,
    pub wait: Option<String>,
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
    pub page_server_reads_report: Option<Box<crate::page_server_read_report::PageServerReadExplanation>>,
    /// Rows the statement has examined so far (MySQL).
    pub rows_examined: Option<f64>,
    pub statement: Option<String>,
    /// The plan being executed. SQL Server fills in the actual counters so far; Postgres and MySQL give the estimated
    /// plan, sent once per statement (`with_plan`).
    pub plan: Option<Plan>,
    /// Per-operator progress; empty when the engine doesn't report it.
    pub nodes: Vec<NodeProgress>,
    /// How far along the whole statement is, 0..1, and what that number is based on.
    pub percent: Option<f64>,
    pub percent_basis: Option<String>,
    /// The operator doing most of the work right now.
    pub hot_node: Option<u32>,
    /// A maintenance step the engine reports progress for (Postgres CREATE INDEX/VACUUM/COPY…, MySQL stages).
    pub phase: Option<String>,
    pub phase_percent: Option<f64>,
    pub phase_percent_basis: Option<String>,
    /// Why the view is coarser than full per-operator progress on this engine or server, in plain language.
    pub note: Option<String>,
    pub current_work: Option<Box<crate::telemetry::CurrentRequestWorkSnapshot>>,
    pub current_work_report: Option<Box<crate::CurrentRequestWorkReport>>,
    /// Independent session observations carry no request-generation or cached-plan ownership.
    pub session_context: Option<Box<SessionProgressContext>>,
    /// An opaque cache key from native request ownership, not SQL text or a session number alone.
    pub request_key: Option<String>,
}

#[cfg(feature = "telemetry")]
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SessionProgressContext {
    pub source: String,
    pub context: crate::telemetry::NativeReadContext,
    pub observed_at: String,
    pub session: String,
    pub database: String,
}

#[cfg(feature = "telemetry")]
impl SessionProgressContext {
    pub fn is_valid(&self) -> bool {
        use crate::telemetry::{NativeIdentity, ObservationBounds};
        NativeIdentity::new(&self.source).is_valid()
            && NativeIdentity::new(&self.session).is_valid()
            && self.context.is_valid()
            && self.context.target.database().is_some_and(|target| target.database == self.database)
            && ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
    }
}

#[cfg(feature = "telemetry")]
impl QueryProgress {
    pub fn unobserved(session: &str, engine: EngineId, taken_at: String) -> QueryProgress {
        QueryProgress {
            session: session.to_string(),
            engine,
            taken_at,
            running: None,
            state: None,
            wait: None,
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
            percent: None,
            percent_basis: None,
            hot_node: None,
            phase: None,
            phase_percent: None,
            phase_percent_basis: None,
            note: None,
            current_work: None,
            current_work_report: None,
            session_context: None,
            request_key: None,
        }
    }

    /// Overall progress from per-operator progress, weighting each operator by its estimated cost, and the operator
    /// working hardest right now (most time of its own among those still running).
    pub fn summarize_nodes(&mut self) {
        let Some(plan) = &self.plan else { return };
        if self.nodes.is_empty() {
            return;
        }
        let costs: std::collections::HashMap<u32, f64> =
            plan.nodes().iter().map(|n| (n.id, n.self_cost.max(plan.total_cost.max(1e-9) * 0.001))).collect();
        let (mut done, mut weight) = (0.0, 0.0);
        for node in &self.nodes {
            let w = costs.get(&node.node_id).copied().unwrap_or(0.0);
            if let Some(f) = node.fraction() {
                done += w * f;
                weight += w;
            }
        }
        if weight > 0.0 {
            self.percent = Some((done / weight).clamp(0.0, 0.99));
            self.percent_basis =
                Some("Rows each operator has produced against the optimizer's estimate, weighted by cost".to_string());
        }
        let own = self_times_from_progress(plan, &self.nodes);
        self.hot_node = self
            .nodes
            .iter()
            .filter(|n| n.state == NodeState::Running)
            .filter_map(|n| own.get(&n.node_id).map(|t| (n.node_id, *t)))
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(id, _)| id);
    }
}

#[cfg(feature = "telemetry")]
fn self_times_from_progress(plan: &Plan, nodes: &[NodeProgress]) -> std::collections::HashMap<u32, f64> {
    let elapsed: std::collections::HashMap<u32, f64> =
        nodes.iter().filter_map(|n| n.elapsed_ms.or(n.cpu_ms).map(|t| (n.node_id, t))).collect();
    own_times(&plan.root, &|node| elapsed.get(&node.id).copied())
}

pub fn actual_summary_in(view: crate::engines::PlanView<'_>) -> Option<ActualSummary> {
    culprit_model::plan::actual::actual_summary_for(view.wire().portable(), || trigger_timings_in(view))
}

pub fn trigger_timings_in(view: crate::engines::PlanView<'_>) -> Vec<TriggerTiming> {
    culprit_model::plan::actual::trigger_timings_for(
        view.wire().portable(),
        view.policy().supports_plan_trigger_timings(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Properties;
    use crate::plan::NodeKind;

    fn node(id: u32, time: f64, est: f64, act: f64, cost: f64, children: Vec<PlanNode>) -> PlanNode {
        PlanNode {
            names: Default::default(),
            facts: Default::default(),
            id,
            op: format!("op{id}"),
            kind: NodeKind::Other,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: None,
            est_rows: est,
            est_executions: 1.0,
            act_rows: Some(act),
            act_executions: Some(1.0),
            rows_read: None,
            table_rows: None,
            subtree_cost: cost,
            self_cost: cost,
            act_time_ms: Some(time),
            runtime: None,
            warnings: vec![],
            props: Properties::new(),
            children,
        }
    }

    fn plan(root: PlanNode) -> Plan {
        plan_for(crate::engine_ids::POSTGRES, root)
    }

    fn plan_for(engine: crate::EngineId, root: PlanNode) -> Plan {
        Plan::new(crate::PortablePlan {
            facts: Default::default(),
            view: None,
            engine,
            kind: PlanKind::Actual,
            statement: None,
            total_cost: 10.0,
            root,
            warnings: vec![],
            index_hints: vec![],
            props: Properties::new(),
            raw: None,
            insights: None,
        })
        .unwrap()
    }

    #[test]
    fn own_time_subtracts_inputs() {
        let p = plan(node(0, 100.0, 1.0, 1.0, 1.0, vec![node(1, 90.0, 10.0, 50_000.0, 9.0, vec![])]));
        let own = self_times(&p).unwrap();
        assert_eq!(own[&0], 10.0);
        assert_eq!(own[&1], 90.0);
        let roster = culprit_portable_roster::builtin_roster();
        let s = actual_summary_in(crate::test_support::plan(&roster, &p)).unwrap();
        assert_eq!((s.slowest_node, s.elapsed_ms), (Some(1), Some(100.0)));
        assert_eq!(s.worst_estimate_node, Some(1), "50,000 rows against an estimate of 10");
    }

    #[test]
    fn a_scan_a_limit_stopped_is_not_the_worst_estimate() {
        let roster = culprit_portable_roster::builtin_roster();
        // The scan's 50,000 rows are its estimate for a full run; the Limit took 10 and stopped it.
        let mut limit = node(0, 10.0, 10.0, 10.0, 1.0, vec![node(1, 9.0, 50_000.0, 10.0, 9.0, vec![])]);
        limit.op = "Limit".into();
        let s = crate::actual::actual_summary_in(crate::test_support::plan(&roster, &plan(limit))).unwrap();
        assert_eq!((s.worst_estimate_node, s.worst_estimate), (None, None));
    }

    #[test]
    fn batch_mode_and_untimed_operators_are_not_double_counted() {
        let mut join = node(
            3,
            7.0,
            1.0,
            1.0,
            1.0,
            vec![node(4, 10.0, 1.0, 1.0, 1.0, vec![]), node(5, 6.0, 1.0, 1.0, 1.0, vec![])],
        );
        let mut hash = node(2, 15.0, 1.0, 1.0, 1.0, vec![]);
        for n in [&mut join, &mut hash] {
            n.facts_mut().actual_execution_mode = Some(crate::PlanExecutionMode::Batch);
        }
        for child in &mut join.children {
            child.facts_mut().actual_execution_mode = Some(crate::PlanExecutionMode::Batch);
        }
        hash.children.push(join);
        let mut compute = node(1, 0.0, 1.0, 1.0, 1.0, vec![hash]);
        compute.act_time_ms = None;
        let root = node(0, 47.0, 1.0, 1.0, 1.0, vec![compute]);
        let own = self_times(&plan_for(crate::engine_ids::MSSQL, root)).unwrap();
        assert_eq!(own[&0], 9.0, "the exchange only waited for its batch-mode inputs (38 ms)");
        assert_eq!((own[&1], own[&2], own[&3]), (0.0, 15.0, 7.0));
        assert_eq!(own.values().sum::<f64>(), 47.0);
    }

    #[cfg(feature = "telemetry")]
    #[test]
    fn progress_weights_operators_by_cost() {
        let p = plan(node(0, 0.0, 1.0, 0.0, 1.0, vec![node(1, 0.0, 1000.0, 0.0, 9.0, vec![])]));
        let mut progress = QueryProgress::unobserved("52", crate::engine_ids::MSSQL, String::new());
        progress.running = Some(true);
        progress.plan = Some(p);
        progress.nodes = vec![
            NodeProgress {
                node_id: 0,
                state: NodeState::Running,
                rows: 0.0,
                est_rows: 1.0,
                elapsed_ms: Some(400.0),
                cpu_ms: None,
                logical_reads: None,
            },
            NodeProgress {
                node_id: 1,
                state: NodeState::Running,
                rows: 500.0,
                est_rows: 1000.0,
                elapsed_ms: Some(390.0),
                cpu_ms: None,
                logical_reads: None,
            },
        ];
        progress.summarize_nodes();
        let pct = progress.percent.unwrap();
        assert!((pct - 0.45).abs() < 0.01, "{pct}");
        assert_eq!(progress.hot_node, Some(1), "the scan does the work; the root only waits on it");
    }

    #[test]
    fn rows_only_actuals_do_not_report_unknown_timings_as_zero() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut p = plan(node(0, 0.0, 1.0, 1.0, 1.0, vec![]));
        p.facts_mut().cpu_ms = Some(0.0);
        p.facts_mut().memory_granted_kb = Some(1024.0);
        let actual = crate::actual::actual_summary_in(crate::test_support::plan(&roster, &p)).unwrap();
        assert!(!actual.timed);
        assert_eq!((actual.elapsed_ms, actual.cpu_ms, actual.slowest_node), (None, None, None));
        assert_eq!(actual.rows, Some(1.0));
        assert_eq!((actual.memory_granted_kb, actual.memory_used_kb), (Some(1024.0), None));
        assert_eq!(actual.spill_pages, None);
        p.edit_portable(|plan| {
            plan.root.act_time_ms = Some(10.0);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            crate::actual::actual_summary_in(crate::test_support::plan(&roster, &p)).unwrap().cpu_ms,
            Some(0.0),
            "a timed run can measure zero CPU"
        );
    }

    #[test]
    fn actual_summary_ties_follow_tree_order_and_keep_trigger_time_separate() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut p = plan(node(
            0,
            10.0,
            1.0,
            1.0,
            1.0,
            vec![node(2, 5.0, 1.0, 1.0, 1.0, vec![]), node(1, 5.0, 1.0, 1.0, 1.0, vec![])],
        ));
        p.facts_mut().trigger_timings =
            vec![TriggerTiming { name: "audit".into(), relation: None, time_ms: 120.5, calls: Some(10.0) }];
        for _ in 0..10 {
            let actual = crate::actual::actual_summary_in(crate::test_support::plan(&roster, &p)).unwrap();
            assert_eq!(actual.slowest_node, Some(2));
            assert_eq!(actual.operator_time_ms, Some(10.0));
            assert_eq!(actual.elapsed_ms, Some(10.0));
            assert_eq!(actual.triggers.len(), 1);
            assert_eq!(actual.triggers[0].time_ms, 120.5);
        }
    }

    #[test]
    fn actual_worker_distribution_requires_real_nonnegative_counts() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut p = plan(node(0, 10.0, 1.0, 1.0, 1.0, vec![]));
        p.edit_portable(|plan| {
            plan.root.runtime = Some(NodeRuntime { thread_rows: vec![95_000.0, 5_000.0], ..Default::default() });
            Ok(())
        })
        .unwrap();
        let skew = crate::actual::actual_summary_in(crate::test_support::plan(&roster, &p)).unwrap().skew.unwrap();
        assert_eq!((skew.node, skew.threads, skew.busiest), (0, 2, 0.95));
        p.edit_portable(|plan| {
            plan.root.runtime.as_mut().unwrap().thread_rows[1] = -1.0;
            Ok(())
        })
        .unwrap();
        assert!(crate::actual::actual_summary_in(crate::test_support::plan(&roster, &p)).unwrap().skew.is_none());
        // Times no clock can read are unknown as they're read, never a measured value.
        let mut read = serde_json::to_value(crate::PlanFacts::default()).unwrap();
        (read["elapsed_ms"], read["cpu_ms"]) = ((-5.0).into(), (-1.0).into());
        *p.facts_mut() = serde_json::from_value(read).unwrap();
        let actual = crate::actual::actual_summary_in(crate::test_support::plan(&roster, &p)).unwrap();
        assert_eq!(actual.elapsed_ms, Some(10.0));
        assert_eq!(actual.cpu_ms, None);
    }
}
