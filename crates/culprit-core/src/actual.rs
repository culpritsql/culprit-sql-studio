//! What actually happened when a statement ran: runtime counters on plan operators (actual plans, the last actual plan
//! SQL Server kept, live progress), and the progress of a statement that is still running.

use culprit_model::actual::{ActualSummary, TriggerTiming};
#[cfg(test)]
use culprit_model::plan::{PlanKind, PlanNode};
#[cfg(test)]
mod page_server_io;

pub use crate::facts::mssql::explain_page_server_reads;

pub type QueryProgress = culprit_protocol::query_progress::QueryProgress<
    culprit_portable_roster::BuiltinPlan,
    crate::telemetry::CurrentRequestWorkSnapshot,
    culprit_mssql_portable::reports::page_reads::PageServerReadExplanation,
>;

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
    use super::{PlanKind, PlanNode, QueryProgress, actual_summary_in};
    use culprit_model::Properties;
    use culprit_model::plan::NodeKind;
    use culprit_model::{
        actual::{NodeProgress, NodeRuntime, NodeState, TriggerTiming},
        plan::actual::self_times,
    };
    use culprit_portable_roster::BuiltinPlan as Plan;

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
        plan_for(culprit_portable_roster::engine_ids::POSTGRES, root)
    }

    fn plan_for(engine: culprit_model::EngineId, root: PlanNode) -> Plan {
        Plan::new(culprit_model::plan::PortablePlan {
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
            n.facts_mut().actual_execution_mode = Some(culprit_model::plan::facts::PlanExecutionMode::Batch);
        }
        for child in &mut join.children {
            child.facts_mut().actual_execution_mode = Some(culprit_model::plan::facts::PlanExecutionMode::Batch);
        }
        hash.children.push(join);
        let mut compute = node(1, 0.0, 1.0, 1.0, 1.0, vec![hash]);
        compute.act_time_ms = None;
        let root = node(0, 47.0, 1.0, 1.0, 1.0, vec![compute]);
        let own = self_times(&plan_for(culprit_portable_roster::engine_ids::MSSQL, root)).unwrap();
        assert_eq!(own[&0], 9.0, "the exchange only waited for its batch-mode inputs (38 ms)");
        assert_eq!((own[&1], own[&2], own[&3]), (0.0, 15.0, 7.0));
        assert_eq!(own.values().sum::<f64>(), 47.0);
    }

    #[test]
    fn progress_weights_operators_by_cost() {
        let p = plan(node(0, 0.0, 1.0, 0.0, 1.0, vec![node(1, 0.0, 1000.0, 0.0, 9.0, vec![])]));
        let mut progress = QueryProgress::unobserved("52", p.engine.clone(), String::new());
        progress.running = Some(true);
        progress.plan = Some(p);
        progress.nodes = vec![
            NodeProgress {
                node_id: 0,
                state: NodeState::Running,
                rows: Some(0.0),
                est_rows: Some(1.0),
                elapsed_ms: Some(400.0),
                cpu_ms: None,
                logical_reads: None,
            },
            NodeProgress {
                node_id: 1,
                state: NodeState::Running,
                rows: Some(500.0),
                est_rows: Some(1000.0),
                elapsed_ms: Some(390.0),
                cpu_ms: None,
                logical_reads: None,
            },
        ];
        progress.summarize_nodes();
        let pct = progress.estimate.as_ref().unwrap().fraction();
        assert!((pct - 0.45).abs() < 0.01, "{pct}");
        assert_eq!(progress.hot_node, Some(1), "the scan does the work; the root only waits on it");

        let command =
            culprit_protocol::query_progress::StatementEstimate::Command { fraction: 0.3, basis: "native".into() };
        progress.estimate = Some(command.clone());
        progress.summarize_nodes();
        assert_eq!(progress.estimate, Some(command));
        progress.estimate = None;
        for id in [0, 27] {
            let mut ambiguous = progress.clone();
            ambiguous.nodes[1].node_id = id;
            ambiguous.summarize_nodes();
            assert!(ambiguous.estimate.is_none() && ambiguous.hot_node.is_none() && ambiguous.nodes.is_empty());
        }
        progress.running = Some(false);
        progress.summarize_nodes();
        assert!(progress.estimate.is_none() && progress.hot_node.is_none() && progress.nodes.is_empty());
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
        let mut read = serde_json::to_value(culprit_model::plan::facts::PlanFacts::default()).unwrap();
        (read["elapsed_ms"], read["cpu_ms"]) = ((-5.0).into(), (-1.0).into());
        *p.facts_mut() = serde_json::from_value(read).unwrap();
        let actual = crate::actual::actual_summary_in(crate::test_support::plan(&roster, &p)).unwrap();
        assert_eq!(actual.elapsed_ms, Some(10.0));
        assert_eq!(actual.cpu_ms, None);
    }
}
