//! A plan can count accesses without establishing selectivity or complete input size.

use super::*;
use crate::plan::rules::tests::{plan, step};
use culprit_model::plan::facts::PlanAccessRows;

mod completion;

fn scan(estimated: f64, actual: f64, expected_output: f64, actual_output: f64) -> PlanNode {
    let mut node = step(1, "Table Scan", NodeKind::Scan, expected_output, actual_output, 1.0);
    node.facts.access_rows = PlanAccessRows::new(Some(estimated), Some(actual));
    node
}

fn measure(node: PlanNode) -> Option<AccessMeasurement> {
    let plan = plan(PlanKind::Actual, node);
    AccessMeasurement::from_node(&Cx::new(&plan, &crate::PLAN_POLICY), &plan.root)
}

#[test]
fn only_serial_scans_and_seeks_scale_the_estimate_to_whole_executions() {
    let mut read = scan(120.0, 900.0, 5.0, 27.0);
    read.act_executions = Some(3.0);
    for kind in [NodeKind::Scan, NodeKind::Seek] {
        read.kind = kind;
        let access = measure(read.clone()).unwrap();
        assert_eq!((access.estimated_accessed(), access.actual_accessed()), (360.0, 900.0));
        assert_eq!(access.output_counts(), Some((15.0, 27.0)));
        assert!(!access.completed_input());
    }
    let mut workers = read.clone();
    workers.facts.parallel_threads = Some(2);
    assert!(measure(workers).is_none());
    let mut sort = read.clone();
    sort.kind = NodeKind::Sort;
    assert!(measure(sort).is_none());
    for executions in [None, Some(0.0), Some(1.5), Some(f64::INFINITY), Some(f64::NAN)] {
        read.act_executions = executions;
        assert!(measure(read.clone()).is_none(), "{executions:?}");
    }
}

#[test]
fn neither_estimates_nor_observations_can_return_more_than_they_read() {
    for invalid in [-1.0, 101.0, f64::NAN, f64::INFINITY] {
        assert!(measure(scan(100.0, 100.0, invalid, 100.0)).is_none());
        assert!(measure(scan(100.0, 100.0, 100.0, invalid)).is_none());
    }
    let mut overflow = scan(f64::MAX, 1.0, 0.0, 1.0);
    overflow.act_executions = Some(2.0);
    assert!(measure(overflow).is_none());
    for access in [None, PlanAccessRows::new(None, Some(1.0)), PlanAccessRows::new(Some(1.0), None)] {
        let mut read = scan(1.0, 1.0, 1.0, 1.0);
        read.facts.access_rows = access;
        assert!(measure(read).is_none());
    }
}

#[test]
fn the_volume_and_the_fraction_that_passed_the_filter_need_separate_evidence() {
    use AccessDifference::*;
    for (estimated, actual, expected, kept, why) in [
        (100.0, 1000.0, 10.0, 100.0, Volume),
        (100.0, 100.0, 1.0, 50.0, Selectivity),
        (100.0, 1000.0, 1.0, 500.0, Both),
        (100.0, 100.0, 90.0, 90.0, Undetermined),
        (0.0, 100.0, 0.0, 10.0, Volume),
        (100.0, 0.0, 10.0, 0.0, Volume),
        (0.0, 0.0, 0.0, 0.0, Undetermined),
    ] {
        let access = measure(scan(estimated, actual, expected, kept)).unwrap();
        assert_eq!(access.difference(), Some(why), "{estimated} -> {actual}, {expected} -> {kept}");
    }
    let mut partial = scan(1.0, 100.0, 1.0, 10.0);
    partial.set_stated_rows(None);
    let access = measure(partial).unwrap();
    assert!(access.underestimated());
    assert_eq!(access.difference(), None);
    assert!(access.output_detail().is_none());
}

#[test]
fn an_underestimate_needs_both_material_growth_and_enough_observed_rows() {
    for (estimated, actual, expected) in
        [(10.0, 100.0, true), (11.0, 100.0, false), (1.0, 99.0, false), (0.0, 100.0, true), (10_000.0, 100.0, false)]
    {
        let access = measure(scan(estimated, actual, 0.0, 0.0)).unwrap();
        assert_eq!(access.underestimated(), expected, "{estimated} -> {actual}");
    }
}
