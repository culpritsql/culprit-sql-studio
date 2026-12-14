//! Runtime progress of a statement that is still running, specialized over Core union types.

pub type QueryProgress = culprit_protocol::query_progress::QueryProgress<
    culprit_portable_roster::BuiltinPlan,
    crate::telemetry::CurrentRequestWorkSnapshot,
    RequestPageReport,
>;

pub type RequestPageReport = culprit_mssql_portable::reports::page_reads::PageServerReadExplanation;

#[cfg(test)]
mod tests {
    use super::QueryProgress;
    use culprit_model::Properties;
    use culprit_model::actual::{NodeProgress, NodeState};
    use culprit_model::plan::{NodeKind, PlanKind, PlanNode};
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
        Plan::new(culprit_model::plan::PortablePlan {
            facts: Default::default(),
            view: None,
            engine: culprit_portable_roster::engine_ids::POSTGRES,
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
}
