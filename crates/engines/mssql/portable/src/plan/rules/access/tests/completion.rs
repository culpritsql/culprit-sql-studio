//! Only a completed serial scan on a fully consuming path measures the size of the parameter.

use super::*;
use crate::plan::rules::test_support::{completed_parameter_scan, serial};
use culprit_model::native_counters::MAX_EXACT_COUNT;

fn aggregate() -> PlanNode {
    let mut root = serial(step(0, "Stream Aggregate", NodeKind::Aggregate, 1.0, 1.0, 1.0));
    root.children.push(completed_parameter_scan());
    root
}

fn hash_join() -> PlanNode {
    let mut join = serial(step(0, "Hash Match", NodeKind::Join, 10.0, 100.0, 1.0));
    join.facts.hash_build_input = Some(1);
    join.facts.inner_join = Some(true);
    let probe = serial(step(2, "Table Scan", NodeKind::Scan, 15.0, 15.0, 1.0));
    join.children = vec![completed_parameter_scan(), probe];
    join
}

fn measured_input(plan: &PortablePlan) -> (bool, bool) {
    let cx = Cx::new(plan, &crate::PLAN_POLICY);
    let node = plan.nodes().into_iter().find(|node| node.id == 1).unwrap();
    let access = AccessMeasurement::from_node(&cx, node).expect("access counts still stand on their own");
    (access.completed_input(), access.root_output_detail(&cx, node).is_some())
}

#[test]
fn the_statement_output_is_separate_only_for_a_complete_input_below_the_root() {
    assert_eq!(measured_input(&plan(PlanKind::Actual, completed_parameter_scan())), (true, false));
    assert_eq!(measured_input(&plan(PlanKind::Actual, aggregate())), (true, true));
    assert_eq!(measured_input(&plan(PlanKind::Estimated, aggregate())), (false, false));
    let mut ambiguous = hash_join();
    ambiguous.children[1].id = 1;
    assert_eq!(measured_input(&plan(PlanKind::Actual, ambiguous)), (false, false));
    let mut missing = completed_parameter_scan();
    missing.act_rows = None;
    assert_eq!(measured_input(&plan(PlanKind::Actual, missing)), (false, false));
}

#[test]
fn the_last_exact_row_count_can_be_reported_but_never_a_rounded_or_fractional_count() {
    let last = MAX_EXACT_COUNT as f64;
    assert!(exact_observed_rows(0.0));
    assert!(exact_observed_rows(last));
    for rows in [-1.0, 0.5, last + 2.0, f64::INFINITY, f64::NAN] {
        assert!(!exact_observed_rows(rows), "{rows}");
    }
}

fn incomplete(mut node: PlanNode, change: impl FnOnce(&mut PlanNode)) {
    change(&mut node);
    assert_eq!(measured_input(&plan(PlanKind::Actual, node)), (false, false));
}

#[test]
fn a_completed_stream_alone_does_not_count_the_parameter() {
    incomplete(completed_parameter_scan(), |node| node.facts.relational_input = None);
    incomplete(completed_parameter_scan(), |node| node.kind = NodeKind::Seek);
    incomplete(completed_parameter_scan(), |node| node.index = Some("by_id".into()));
    incomplete(completed_parameter_scan(), |node| node.seek_predicate = Some("id = 1".into()));
    incomplete(completed_parameter_scan(), |node| node.act_executions = Some(2.0));
    incomplete(completed_parameter_scan(), |node| node.facts.estimated_rows_without_goal = Some(100.0));
    incomplete(completed_parameter_scan(), |node| node.facts.scan_completion = None);
    incomplete(completed_parameter_scan(), |node| node.act_rows = Some(4.5));
    incomplete(completed_parameter_scan(), |node| {
        node.facts.access_rows.as_mut().unwrap().actual_total = Some(1_000.5)
    });
    incomplete(completed_parameter_scan(), |node| {
        node.children.push(step(2, "Compute", NodeKind::Compute, 1.0, 1.0, 1.0))
    });
}

#[test]
fn an_early_stop_or_a_repeat_in_the_parent_keeps_the_input_size_unknown() {
    incomplete(aggregate(), |root| root.facts.estimated_rows_without_goal = Some(2.0));
    incomplete(aggregate(), |root| root.facts.parallel_operator = Some(true));
    incomplete(aggregate(), |root| root.facts.serial_execution_count = None);
    incomplete(aggregate(), |root| root.kind = NodeKind::Other);
}

#[test]
fn only_the_build_side_of_a_serial_inner_hash_join_is_known_to_be_fully_read() {
    assert_eq!(measured_input(&plan(PlanKind::Actual, hash_join())), (true, true));
    let mut detached = hash_join();
    detached.facts.hash_build_input = Some(42);
    assert!(!consumes_complete_input(&detached, 42), "the build ID must identify a child of this join");
    incomplete(hash_join(), |join| join.facts.hash_build_input = Some(2));
    incomplete(hash_join(), |join| join.facts.inner_join = Some(false));
    incomplete(hash_join(), |join| join.facts.parallel_operator = None);
    incomplete(hash_join(), |join| join.children.truncate(1));
    incomplete(hash_join(), |join| join.children[1].facts.parallel_operator = Some(true));
    incomplete(hash_join(), |join| join.children[1].facts.estimated_rows_without_goal = Some(30.0));
    incomplete(hash_join(), |join| join.children[1].facts.serial_execution_count = None);
}

#[test]
fn serial_evidence_requires_a_consistent_native_count_and_a_single_population() {
    let count = |native: &str, observed: f64| {
        let mut read = completed_parameter_scan();
        read.facts.serial_execution_count = Some(native.into());
        read.act_executions = Some(observed);
        serial_executions(&read)
    };
    assert_eq!(count("1", 1.0), Some(1.0));
    assert_eq!(count("0", 0.0), None);
    assert_eq!(count("01", 1.0), None);
    assert_eq!(count("1", 2.0), None);
    let last = MAX_UNROUNDED_COUNT;
    assert_eq!(count(&last.to_string(), last as f64), Some(last as f64));
    assert_eq!(count(&MAX_EXACT_COUNT.to_string(), MAX_EXACT_COUNT as f64), None);
    let mut read = completed_parameter_scan();
    read.facts.parallel_threads = Some(2);
    assert_eq!(serial_executions(&read), None);
    read.facts.parallel_threads = None;
    read.act_rows = Some(1.5);
    assert_eq!(serial_executions(&read), None);
}
