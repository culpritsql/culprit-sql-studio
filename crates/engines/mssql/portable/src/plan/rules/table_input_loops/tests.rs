//! Only measured work on both sides of the loop can support a finding about repeated access.

use super::*;
use crate::plan::rules::test_support::{completed_parameter_scan, plan, scan, serial, step};
use culprit_model::plan::facts::PlanAccessRows;

fn nested(executions: u32, rows_read: f64) -> PlanNode {
    let calls = f64::from(executions);
    let mut outer = completed_parameter_scan();
    outer.object = Some("@requests".into());
    outer.act_rows = Some(calls);
    outer.facts.access_rows = PlanAccessRows::new(Some(100.0), Some(calls));
    let mut inner = scan(1.0, rows_read, 1.0, calls);
    inner.id = 2;
    inner.act_executions = Some(calls);
    inner.facts.serial_execution_count = Some(executions.to_string());
    inner.facts.parallel_operator = Some(false);
    inner.object = Some("dbo.Items".into());
    let mut join = serial(step(0, "Nested Loops", NodeKind::Join, 100.0, calls, 1.0));
    join.facts.inner_join = Some(true);
    join.children = vec![outer, inner];
    join
}

fn costly_loop() -> PlanNode {
    nested(10_000, 1_000_000.0)
}

fn findings(root: PlanNode) -> Vec<Draft> {
    let plan = plan(PlanKind::Actual, root);
    tvp_loops(&Cx::new(&plan, &crate::PLAN_POLICY))
}

fn refuse(edit: impl FnOnce(&mut PlanNode)) {
    let mut join = costly_loop();
    edit(&mut join);
    assert!(findings(join).is_empty());
}

#[test]
fn the_loop_requires_both_repetition_and_substantial_work_per_invocation() {
    let finding = findings(costly_loop()).remove(0);
    assert_eq!(finding.nodes, [0, 1, 2]);
    assert_eq!(finding.cap, Severity::Medium);
    assert!(findings(nested(9_999, 1_000_000.0)).is_empty());
    assert!(findings(nested(10_000, 999_999.0)).is_empty());
    let mut ordinary = costly_loop();
    ordinary.children[0].est_rows = 1_001.0;
    ordinary.children[0].facts.access_rows.as_mut().unwrap().estimated_per_execution = Some(1_001.0);
    assert!(findings(ordinary).is_empty());
}

#[test]
fn a_mismatched_execution_or_row_population_cannot_measure_repeated_access() {
    refuse(|join| join.children[0].act_rows = Some(9_999.0));
    refuse(|join| join.children[0].facts.access_rows.as_mut().unwrap().actual_total = Some(10_000.5));
    refuse(|join| join.children[1].facts.access_rows.as_mut().unwrap().actual_total = Some(1_000_000.5));
    refuse(|join| join.children[1].act_rows = Some(1_000_001.0));
    refuse(|join| join.children[1].act_rows = None);
    refuse(|join| join.children[1].facts.access_rows = None);
    refuse(|join| join.children[1].facts.serial_execution_count = None);
}

#[test]
fn the_predicate_and_single_serial_path_are_required_even_when_the_numbers_match() {
    refuse(|join| join.kind = NodeKind::Other);
    refuse(|join| join.op = "Hash Match".into());
    refuse(|join| join.warnings.push(PlanWarning::NoJoinPredicate));
    refuse(|join| join.facts.inner_join = Some(false));
    refuse(|join| join.facts.serial_execution_count = None);
    refuse(|join| join.id = 1);
    refuse(|join| join.children[1].facts.parallel_operator = Some(true));
    refuse(|join| join.children[1].facts.estimated_rows_without_goal = Some(4.0));
    let estimated = plan(PlanKind::Estimated, costly_loop());
    assert!(tvp_loops(&Cx::new(&estimated, &crate::PLAN_POLICY)).is_empty());
}

#[test]
fn the_inner_access_must_belong_to_one_stored_table() {
    refuse(|join| join.children[1].kind = NodeKind::Lookup);
    refuse(|join| join.children[1].object = None);
    refuse(|join| join.children[1].object = Some("@other".into()));
    refuse(|join| join.children[1].children.push(step(7, "Sort", NodeKind::Sort, 1.0, 1.0, 1.0)));
}

#[test]
fn the_outer_access_must_be_a_completed_table_parameter_scan() {
    let refuse_scan = |edit: fn(&mut PlanNode)| refuse(|join| edit(&mut join.children[0]));
    refuse_scan(|read| read.kind = NodeKind::Seek);
    refuse_scan(|read| read.index = Some("ix".into()));
    refuse_scan(|read| read.seek_predicate = Some("id = 7".into()));
    refuse_scan(|read| read.children.push(step(7, "Sort", NodeKind::Sort, 1.0, 1.0, 1.0)));
    refuse_scan(|read| read.facts.relational_input = None);
    refuse_scan(|read| read.facts.scan_completion = None);
    refuse_scan(|read| read.facts.estimated_rows_unavailable = true);
}

fn wrapped(mut operator: PlanNode) -> PlanNode {
    let mut join = costly_loop();
    operator.children.push(join.children.remove(0));
    join.children.insert(0, operator);
    join
}

#[test]
fn an_intermediate_step_must_preserve_actual_and_estimated_rows() {
    let sort = serial(step(3, "Sort", NodeKind::Sort, 100.0, 10_000.0, 1.0));
    assert_eq!(findings(wrapped(sort.clone())).remove(0).nodes, [0, 1, 2]);
    let reject = |edit: fn(&mut PlanNode)| {
        let mut changed = sort.clone();
        edit(&mut changed);
        assert!(findings(wrapped(changed)).is_empty());
    };
    reject(|node| node.act_rows = Some(9_999.0));
    reject(|node| node.est_rows = 99.0);
    reject(|node| node.facts.serial_execution_count = None);
    reject(|node| node.predicate = Some("id > 0".into()));
    reject(|node| node.seek_predicate = Some("id = 7".into()));
    reject(|node| node.object = Some("dbo.Items".into()));
    reject(|node| node.index = Some("ix".into()));
    reject(|node| node.kind = NodeKind::Aggregate);
    reject(|node| node.facts.estimated_rows_unavailable = true);
}

#[test]
fn a_deferred_scalar_may_lack_counters_but_partial_counters_cannot_be_ignored() {
    let mut scalar = step(3, "Compute Scalar", NodeKind::Compute, 100.0, 0.0, 1.0);
    scalar.act_rows = None;
    scalar.act_executions = None;
    scalar.facts.parallel_operator = Some(false);
    assert_eq!(findings(wrapped(scalar.clone())).remove(0).nodes, [0, 1, 2]);
    let reject = |edit: fn(&mut PlanNode)| {
        let mut changed = scalar.clone();
        edit(&mut changed);
        assert!(!scalar_without_runtime(&changed));
        assert!(findings(wrapped(changed)).is_empty());
    };
    reject(|node| node.kind = NodeKind::Sort);
    reject(|node| node.facts.parallel_operator = None);
    reject(|node| node.act_rows = Some(100.0));
    reject(|node| node.act_executions = Some(1.0));
    reject(|node| node.facts.serial_execution_count = Some("1".into()));
    reject(|node| node.facts.parallel_threads = Some(2));
    reject(|node| node.facts.access_rows = PlanAccessRows::new(None, Some(1.0)));
    reject(|node| node.facts.scan_completion = completed_parameter_scan().facts.scan_completion);
    reject(|node| node.runtime = Some(Default::default()));
    reject(|node| node.act_time_ms = Some(1.0));
    reject(|node| node.rows_read = Some(2.0));
}

#[test]
fn a_parent_result_is_separate_and_only_a_non_repeating_parent_can_supply_it() {
    let mut root = serial(step(3, "Stream Aggregate", NodeKind::Aggregate, 1.0, 1.0, 1.0));
    root.children.push(costly_loop());
    let result = t!("insight.nested_loops.tvp.result", actual = "1");
    assert!(findings(root.clone()).remove(0).detail.render().contains(&result));
    assert!(!findings(costly_loop()).remove(0).detail.render().contains(&result));
    let reject = |edit: fn(&mut PlanNode)| {
        let mut changed = root.clone();
        edit(&mut changed);
        assert!(findings(changed).is_empty());
    };
    reject(|node| node.kind = NodeKind::Other);
    reject(|node| node.facts.parallel_operator = Some(true));
    reject(|node| node.facts.estimated_rows_without_goal = Some(100.0));
    reject(|node| node.facts.serial_execution_count = None);
}
