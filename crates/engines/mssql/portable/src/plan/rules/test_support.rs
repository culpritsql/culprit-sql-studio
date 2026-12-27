//! Measured SQL Server operators for the portable rules that interpret the native evidence.
use super::*;
use culprit_model::plan::facts::{
    PlanAccessRows, PlanScanCompletion, PlanScanThread, RelationalInput, RelationalInputKind, RelationalInputProvenance,
};

pub(super) fn plan(kind: PlanKind, root: PlanNode) -> PortablePlan {
    PortablePlan {
        engine: crate::ID,
        statement: None,
        kind,
        total_cost: 1.0,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Default::default(),
        facts: Default::default(),
        raw: None,
        insights: None,
        view: None,
    }
}

pub(super) fn step(id: u32, op: &str, kind: NodeKind, estimated: f64, actual: f64, runs: f64) -> PlanNode {
    PlanNode {
        names: Default::default(),
        facts: Default::default(),
        id,
        op: op.into(),
        kind,
        detail: None,
        object: None,
        index: None,
        seek_predicate: None,
        predicate: None,
        est_rows: estimated,
        est_executions: runs.max(1.0),
        act_rows: Some(actual),
        act_executions: Some(runs),
        rows_read: None,
        table_rows: None,
        subtree_cost: 1.0,
        self_cost: 1.0,
        act_time_ms: None,
        warnings: Vec::new(),
        props: Default::default(),
        children: Vec::new(),
        runtime: None,
    }
}

pub(super) fn scan(estimated: f64, actual: f64, expected_output: f64, actual_output: f64) -> PlanNode {
    let mut node = step(1, "Table Scan", NodeKind::Scan, expected_output, actual_output, 1.0);
    node.facts.access_rows = PlanAccessRows::new(Some(estimated), Some(actual));
    node
}

pub(super) fn serial(mut node: PlanNode) -> PlanNode {
    node.facts.serial_execution_count = Some("1".into());
    node.facts.parallel_operator = Some(false);
    node
}

pub(super) fn completed_parameter_scan() -> PlanNode {
    let mut node = serial(scan(100.0, 10_000.0, 100.0, 1_000.0));
    node.facts.relational_input = Some(RelationalInput {
        kind: RelationalInputKind::TableValuedParameter,
        provenance: RelationalInputProvenance::NativeParameterMetadata,
    });
    node.facts.scan_completion = Some(PlanScanCompletion {
        parallel: Some(false),
        threads: vec![PlanScanThread {
            thread: 0,
            executions: Some("1".into()),
            end_of_scans: Some("1".into()),
            rebinds: None,
            rewinds: None,
        }],
    });
    node
}
