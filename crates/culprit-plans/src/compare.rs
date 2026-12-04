//! The existing native adapter supplies a borrowed comparison; JSON parameter flags supply no proof.
use culprit_core::engines::ids;

use crate::{PlanDiff, plan_compare};
use culprit_core::{EngineId, Plan, engines::PlanView};

pub(super) fn compare_in(
    a: PlanView<'_>,
    name_a: &str,
    b: PlanView<'_>,
    name_b: &str,
    catalogs: plan_compare::ScenarioCatalogs<'_>,
) -> PlanDiff {
    if let Some(pair) = native_inputs(a.wire(), b.wire(), [a.id(), b.id()]) {
        return plan_compare::compare_native_pair_for(pair, name_a, name_b, catalogs, [a.policy(), b.policy()]);
    }
    crate::plan_diff::diff_for_admitted_pair(a, name_a, b, name_b, catalogs)
}

pub(crate) fn compare_unredacted_export(
    a: PlanView<'_>,
    name_a: &str,
    b: PlanView<'_>,
    name_b: &str,
    catalogs: plan_compare::ScenarioCatalogs<'_>,
) -> PlanDiff {
    let mut diff = crate::plan_diff::diff_for_admitted_pair(a, name_a, b, name_b, catalogs);
    if let Some(pair) = native_inputs(a.wire(), b.wire(), [a.id(), b.id()]) {
        plan_compare::append_native_scenario(&mut diff, &pair, [a, b], name_a, name_b);
    }
    diff
}

pub(crate) fn compare_redacted_in(a: PlanView<'_>, name_a: &str, b: PlanView<'_>, name_b: &str) -> PlanDiff {
    let catalogs = plan_compare::ScenarioCatalogs::default();
    if let Some(pair) = native_inputs(a.wire(), b.wire(), [a.id(), b.id()]) {
        return plan_compare::compare_native_pair_for(pair, name_a, name_b, catalogs, [a.policy(), b.policy()]);
    }
    let (safe_a, safe_b) = (crate::redact_plan_in(a), crate::redact_plan_in(b));
    let safe_a = PlanView::open(&safe_a, a.policy()).expect("redaction preserves plan identity");
    let safe_b = PlanView::open(&safe_b, b.policy()).expect("redaction preserves plan identity");
    crate::plan_diff::diff_for_admitted_pair(safe_a, name_a, safe_b, name_b, catalogs)
}

fn native_inputs<'a>(
    a: &'a Plan,
    b: &'a Plan,
    [owner_a, owner_b]: [EngineId; 2],
) -> Option<plan_compare::NativeRuntimeInputPair<'a>> {
    if owner_a == ids::MSSQL && owner_b == owner_a {
        return Some(crate::mssql::runtime_input_pair(a, b));
    }
    None
}
