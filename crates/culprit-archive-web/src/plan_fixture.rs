use culprit_model::plan::PortablePlan;
use culprit_portable_roster::BuiltinPlan as Plan;

/// Build a new checked pair when a synthetic fixture changes its owner or tree.
pub(crate) fn edit<R>(plan: &mut Plan, edit: impl FnOnce(&mut PortablePlan) -> R) -> R {
    let mut portable = plan.portable().clone();
    let result = edit(&mut portable);
    *plan = Plan::from_parts(portable, plan.native().cloned()).expect("coherent test fixture");
    result
}
