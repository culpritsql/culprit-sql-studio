//! The existing native adapter supplies a borrowed comparison; JSON parameter flags supply no proof.
use crate::{CompareContext, PlanDiff, plan_compare, plan_diff_in, plan_diff_named};
use culprit_core::{Engine, Plan, engines::PlanView};

pub(super) fn compare(a: &Plan, name_a: &str, b: &Plan, name_b: &str, context: &CompareContext) -> PlanDiff {
    if let Some(pair) = native_inputs(a, b, [a.engine, b.engine]) {
        return plan_compare::compare_native_pair(pair, name_a, name_b, context);
    }
    plan_diff_in(a, name_a, b, name_b, context)
}

pub(super) fn compare_in(
    a: PlanView<'_>,
    name_a: &str,
    b: PlanView<'_>,
    name_b: &str,
    catalogs: plan_compare::ScenarioCatalogs<'_>,
) -> PlanDiff {
    if let Some(pair) = native_inputs(a.wire(), b.wire(), [a.id(), b.id()]) {
        return plan_compare::compare_native_pair_for(pair, name_a, name_b, catalogs, Some([a.policy(), b.policy()]));
    }
    crate::plan_diff::diff_for_admitted_pair(a, name_a, b, name_b, catalogs)
}

pub(crate) fn compare_redacted(a: &Plan, name_a: &str, b: &Plan, name_b: &str) -> PlanDiff {
    if let Some(pair) = native_inputs(a, b, [a.engine, b.engine]) {
        return plan_compare::compare_native_pair(pair, name_a, name_b, &CompareContext::default());
    }
    let (a, b) = (crate::redact_plan(a), crate::redact_plan(b));
    plan_diff_named(&a, name_a, &b, name_b)
}

pub(crate) fn compare_redacted_in(a: PlanView<'_>, name_a: &str, b: PlanView<'_>, name_b: &str) -> PlanDiff {
    let catalogs = plan_compare::ScenarioCatalogs::default();
    if let Some(pair) = native_inputs(a.wire(), b.wire(), [a.id(), b.id()]) {
        return plan_compare::compare_native_pair_for(pair, name_a, name_b, catalogs, Some([a.policy(), b.policy()]));
    }
    let (safe_a, safe_b) = (crate::redact_plan_in(a), crate::redact_plan_in(b));
    let safe_a = PlanView::open(&safe_a, a.policy()).expect("redaction preserves plan identity");
    let safe_b = PlanView::open(&safe_b, b.policy()).expect("redaction preserves plan identity");
    crate::plan_diff::diff_for_admitted_pair(safe_a, name_a, safe_b, name_b, catalogs)
}

fn native_inputs<'a>(
    a: &'a Plan,
    b: &'a Plan,
    [owner_a, owner_b]: [Engine; 2],
) -> Option<plan_compare::NativeRuntimeInputPair<'a>> {
    if owner_a == Engine::Mssql && owner_b == owner_a {
        return Some(crate::mssql::runtime_input_pair(a, b));
    }
    None
}
