use super::{super::wire::tests::fixture, *};

/// The plan as a whole says that some join has no predicate, without naming it.
#[test]
fn a_warning_about_the_whole_plan_points_to_its_first_join_if_no_step_has_it() {
    let warnings = |warns: bool| if warns { vec![PlanWarning::NoJoinPredicate] } else { Vec::new() };
    for (plan_warns, step_warns, found) in
        [(false, false, vec![]), (true, false, vec![3]), (false, true, vec![2]), (true, true, vec![2])]
    {
        let mut plan = fixture(4);
        plan.warnings = warnings(plan_warns);
        let first = &mut plan.root.children[0];
        first.kind = NodeKind::Join;
        let second = &mut first.children[0];
        second.kind = NodeKind::Join;
        second.warnings = warnings(step_warns);
        assert_eq!(plan.joins_without_predicate(), found, "the plan warns: {plan_warns}, a step warns: {step_warns}");
    }
}

/// An estimated plan has run for no time at all, and a plan without times can say zero instead of nothing.
#[test]
fn a_plan_says_how_long_it_ran_only_if_somebody_measured_it() {
    let ran = |kind: PlanKind, of_the_root: Option<f64>, of_the_step: Option<f64>, of_the_plan: Option<f64>| {
        let mut plan = fixture(2);
        plan.kind = kind;
        plan.root.act_time_ms = of_the_root;
        plan.root.children[0].act_time_ms = of_the_step;
        plan.facts_mut().elapsed_ms = of_the_plan;
        plan.elapsed_ms()
    };
    let actual = PlanKind::Actual;
    assert_eq!(ran(actual, Some(5.0), None, None), Some(5.0));
    assert_eq!(ran(PlanKind::Estimated, Some(5.0), None, None), None);
    assert_eq!(ran(actual, Some(5.0), None, Some(7.0)), Some(7.0), "the server's own number");
    assert_eq!(ran(actual, None, None, Some(0.0)), None, "nobody measured it");
    assert_eq!(ran(actual, None, Some(3.0), Some(0.0)), Some(0.0), "its steps have times");
    for never in [-5.0, f64::INFINITY, f64::NAN] {
        assert_eq!(ran(actual, Some(never), None, None), None, "{never}");
    }
}
