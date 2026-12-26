//! What the rules read from a step before any of them judges it.

use super::*;
use culprit_model::plan::RelationalInputKind;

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

#[test]
fn a_stored_table_with_a_dot_in_its_name_is_not_taken_for_a_variable() {
    let read = |object: &str| {
        let mut scan = step(0, "Table Scan", NodeKind::Scan, 1.0, 1.0, 1.0);
        scan.object = Some(object.into());
        relational_input_kind(&scan)
    };
    for variable in ["@Rows", "tempdb.dbo.#work"] {
        assert_eq!(read(variable), Some(RelationalInputKind::Unknown), "{variable}");
    }
    for table in ["dbo.Items", "dbo.[archive.@Rows]"] {
        assert_eq!(read(table), None, "{table}");
    }
}
