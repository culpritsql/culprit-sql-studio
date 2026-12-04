//! Tests that exercise the composed codec set rather than a single portable owner.
mod deadlocks;
mod scoped;
mod shares;

use culprit_core::{Plan, PortablePlan};
fn edit<T>(plan: &mut Plan, update: impl FnOnce(&mut PortablePlan) -> T) -> T {
    let mut portable = plan.portable().clone();
    let result = update(&mut portable);
    *plan = if &portable.engine == plan.engine_id() {
        Plan::from_parts(portable, plan.native().cloned())
    } else {
        Plan::new(portable)
    }
    .unwrap();
    result
}

fn portable_input(plan: &Plan) -> culprit_plans::insights::PlanInput<'_> {
    let view = crate::fixture_admission::admit_plan(plan);
    culprit_plans::insights::PlanInput::for_policy(plan.portable(), view.policy())
}

mod availability;
