use super::*;
use crate::plan::rules::test_support::scan;
use culprit_model::plan::facts::{RelationalInput, RelationalInputProvenance};

fn access_plan() -> PortablePlan {
    let mut root = step(0, "Concatenation", NodeKind::Other, 4.0, 4.0, 1.0);
    for (id, rows) in [(1, 200.0), (2, 1_000.0), (3, 500.0), (4, 10_000.0)] {
        let mut read = scan(1.0, rows, 1.0, 1.0);
        read.id = id;
        if id == 4 {
            read.object = Some("dbo.Items".into());
        } else {
            read.object = Some(format!("@input{id}"));
            read.facts.relational_input = Some(RelationalInput {
                kind: RelationalInputKind::LocalTableVariable,
                provenance: RelationalInputProvenance::NativeDeclaration,
            });
        }
        root.children.push(read);
    }
    plan(PlanKind::Actual, root)
}

#[test]
fn report_the_two_largest_underestimated_inputs_even_when_output_counts_match() {
    let plan = access_plan();
    let cx = Cx::new(&plan, &crate::PLAN_POLICY);
    let reported = |told: &[PlanInsight]| {
        table_inputs::access_misestimates(&cx, told).into_iter().map(|finding| finding.nodes).collect::<Vec<_>>()
    };
    assert_eq!(reported(&[]), [vec![2], vec![3]]);
    let output = shared_finding(&cx, PortablePlanRule::Misestimate, 2);
    let spill = shared_finding(&cx, PortablePlanRule::Spill, 3);
    assert_eq!(reported(&[output, spill]), [vec![3], vec![1]]);
}

#[test]
fn an_estimated_plan_or_ambiguous_operator_identity_cannot_support_an_access_finding() {
    let mut plan = access_plan();
    plan.kind = PlanKind::Estimated;
    assert!(table_inputs::access_misestimates(&Cx::new(&plan, &crate::PLAN_POLICY), &[]).is_empty());
    plan.kind = PlanKind::Actual;
    plan.root.children[3].id = 2;
    assert!(table_inputs::access_misestimates(&Cx::new(&plan, &crate::PLAN_POLICY), &[]).is_empty());
}

#[cfg(feature = "plan-codecs")]
#[test]
fn a_bound_seek_mismatch_replaces_the_generic_statistics_fix_only_for_that_step() {
    use crate::plan::test_support::{REUSED_LOOKUP, parse};
    let native = parse(REUSED_LOOKUP).unwrap();
    let cx = Cx::new(native.portable(), &crate::PLAN_POLICY);
    let mut told = [2, 3].map(|id| shared_finding(&cx, PortablePlanRule::Misestimate, id));
    table_inputs::correct_advice(&cx, &mut told);
    assert_eq!(told[0].fix.as_str(), t!("insight.parameter_context.access_fix"));
    assert!(told[0].fix_sql.is_none());
    assert!(told[1].fix_sql.is_some());
}
