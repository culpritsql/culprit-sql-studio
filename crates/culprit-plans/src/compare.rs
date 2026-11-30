//! The existing native adapter supplies a borrowed comparison; JSON parameter flags supply no proof.
use crate::{CompareContext, PlanDiff, plan_compare, plan_diff_in, plan_diff_named};
use culprit_core::Plan;

pub(super) fn compare(a: &Plan, name_a: &str, b: &Plan, name_b: &str, context: &CompareContext) -> PlanDiff {
    if let Some(pair) = native_inputs(a, b) {
        return plan_compare::compare_native_pair(pair, name_a, name_b, context);
    }
    plan_diff_in(a, name_a, b, name_b, context)
}

pub(crate) fn compare_redacted(a: &Plan, name_a: &str, b: &Plan, name_b: &str) -> PlanDiff {
    if let Some(pair) = native_inputs(a, b) {
        return plan_compare::compare_native_pair(pair, name_a, name_b, &CompareContext::default());
    }
    let (a, b) = (culprit_core::redact::redact_plan(a), culprit_core::redact::redact_plan(b));
    plan_diff_named(&a, name_a, &b, name_b)
}

fn native_inputs<'a>(a: &'a Plan, b: &'a Plan) -> Option<plan_compare::NativeRuntimeInputPair<'a>> {
    if a.engine == culprit_core::Engine::Mssql && b.engine == a.engine {
        return Some(crate::mssql::runtime_input_pair(a, b));
    }
    None
}
