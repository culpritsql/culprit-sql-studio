//! Tests that exercise the composed codec set rather than a single portable owner.
mod comparison;
mod comparison_scenarios;
mod deadlocks;
mod depth;
mod exports;
mod facts;
mod failures;
mod fixture;
mod insight_cases;
mod saved;
mod scoped;
mod shares;

use culprit_model::plan::PortablePlan;
use culprit_portable_roster::BuiltinPlan as Plan;
pub(super) fn edit<T>(plan: &mut Plan, update: impl FnOnce(&mut PortablePlan) -> T) -> T {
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

pub(super) fn portable_input(plan: &Plan) -> culprit_plans::insights::PlanInput<'_> {
    let view = crate::fixture_admission::admit_plan(plan);
    culprit_plans::insights::PlanInput::for_policy(plan.portable(), view.policy())
}

mod availability;

fn insight_items(plan: &Plan) -> Vec<culprit_model::plan::PlanInsight> {
    let checked = crate::fixture_admission::admit_plan(plan);
    let input = culprit_core::analysis::plan_presentation::PlanInput::from_view(checked);
    culprit_core::analysis::plan_presentation::insights_in(input).unwrap().items
}

fn redact_fixture(view: culprit_portable_roster::PlanView<'_>) -> Plan {
    culprit_core::analysis::plan_presentation::redact_plan_in(view).unwrap()
}
