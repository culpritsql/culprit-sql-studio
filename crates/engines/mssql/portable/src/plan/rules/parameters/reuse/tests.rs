//! The shared comparison establishes equal statement inputs. The SQL Server rule still has to
//! identify one measured lookup and the corresponding scan, with comparable execution counts.

use super::*;
use crate::plan::test_support::{REUSED_LOOKUP, SINGLE_SCAN, parse};

fn plans() -> (PortablePlan, PortablePlan) {
    (parse(REUSED_LOOKUP).unwrap().portable().clone(), parse(SINGLE_SCAN).unwrap().portable().clone())
}

#[test]
fn the_same_input_comparison_keeps_the_order_of_the_two_plans() {
    let (lookup, scan) = plans();
    let result = lookup_read_comparison(&lookup, &scan).unwrap();
    assert_eq!((result.executions, result.lookup_reads, result.scan_reads), (10_000.0, 30_000.0, 2_000.0));
    assert!(!result.compiled_runtime_equal);
    let forward = judge_same_inputs([(&lookup, "cached"), (&scan, "fresh")]).unwrap();
    let reversed = judge_same_inputs([(&scan, "fresh"), (&lookup, "cached")]).unwrap();
    assert_eq!(forward.steps, [3, 5]);
    assert_eq!(reversed.steps, [5, 3]);
    assert_eq!(forward.detail, reversed.detail);
}

#[test]
fn the_scan_must_be_a_unique_complete_read_of_the_same_binding_and_population() {
    let (lookup, original) = plans();
    let refuse = |edit: fn(&mut PlanNode)| {
        let mut other = original.clone();
        edit(&mut other.root.children[0]);
        assert!(lookup_read_comparison(&lookup, &other).is_none());
    };
    refuse(|scan| scan.kind = NodeKind::Seek);
    refuse(|scan| scan.names.relation = None);
    refuse(|scan| scan.names.alias = None);
    refuse(|scan| scan.facts.parallel_operator = None);
    refuse(|scan| scan.facts.estimated_rows_without_goal = Some(20_000.0));
    refuse(|scan| scan.facts.serial_execution_count = None);
    refuse(|scan| scan.act_rows = Some(9_999.0));
    refuse(|scan| scan.runtime.as_mut().unwrap().logical_reads = Some(2.5));
    refuse(|scan| {
        scan.children.push(crate::plan::rules::test_support::step(8, "Compute", NodeKind::Compute, 1.0, 1.0, 1.0))
    });
    let mut other = original.clone();
    other.kind = PlanKind::Estimated;
    assert!(lookup_read_comparison(&lookup, &other).is_none());
    let mut repeated = original.clone();
    repeated.root.facts.serial_execution_count = Some("2".into());
    repeated.root.act_executions = Some(2.0);
    assert!(lookup_read_comparison(&lookup, &repeated).is_none());
    let mut ambiguous = original;
    let mut second = ambiguous.root.children[0].clone();
    second.id = 7;
    ambiguous.root.children.push(second);
    assert!(lookup_read_comparison(&lookup, &ambiguous).is_none());
}

#[test]
fn the_saving_has_to_reach_both_one_thousand_reads_and_a_factor_of_two() {
    let (mut lookup, mut scan) = plans();
    for (before, after, qualifies) in
        [(30_000.0, 15_000.0, true), (30_000.0, 15_001.0, false), (1_500.0, 500.0, true), (1_500.0, 501.0, false)]
    {
        lookup.root.children[0].children[1].runtime.as_mut().unwrap().logical_reads = Some(before);
        scan.root.children[0].runtime.as_mut().unwrap().logical_reads = Some(after);
        assert_eq!(lookup_read_comparison(&lookup, &scan).is_some(), qualifies, "{before} -> {after}");
    }
}

#[test]
fn a_seek_needs_evidence_that_the_bound_value_differs_from_the_compiled_one() {
    let (mut lookup, _) = plans();
    let has_mismatch = |plan: &PortablePlan| {
        let cx = Cx::new(plan, &crate::PLAN_POLICY);
        access_mismatch(&cx, &plan.root.children[0].children[0]).is_some()
    };
    assert!(has_mismatch(&lookup));
    lookup.facts.parameter_context.as_mut().unwrap().parameters[0].integer_values_equal = Some(true);
    assert!(!has_mismatch(&lookup));
    let context = lookup.facts.parameter_context.as_mut().unwrap();
    context.parameters[0].comparison = PlanParameterComparison::SameRepresentation;
    context.parameters[0].integer_values_equal = None;
    assert!(context.is_valid());
    assert!(!has_mismatch(&lookup));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn without_lookup_reads_the_retained_plan_can_still_prove_the_seek_mismatch() {
    use retained::{RetainedParameterMechanism, retained_parameter_mechanism};
    let roster = culprit_model::Roster::new([&crate::PROFILE], &[&crate::ID]).unwrap();
    let evidence = |xml: &str| {
        let plan = parse(xml).unwrap();
        let admitted = culprit_model::plan::AdmittedPlan::resolve(&plan, &roster).unwrap();
        retained_parameter_mechanism(admitted)
    };
    assert_eq!(evidence(REUSED_LOOKUP), Some(RetainedParameterMechanism::CachedLookup { lookup_nodes: [3].into() }));
    let no_reads = REUSED_LOOKUP.replace(r#"ActualLogicalReads="30000""#, "");
    assert_eq!(evidence(&no_reads), Some(RetainedParameterMechanism::UnderestimatedSeek { seek_nodes: [2].into() }));
    assert_eq!(evidence(SINGLE_SCAN), None);
}
