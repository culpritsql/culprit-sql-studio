//! Comparison and redaction over admitted portable plans.

use crate::PlanDiff;
use crate::insights::PlanInput;
use crate::plan_compare::ScenarioCatalogs;

pub(crate) fn compare_redacted_in(
    before: PlanInput<'_>,
    before_name: &str,
    after: PlanInput<'_>,
    after_name: &str,
) -> PlanDiff {
    let a = crate::redact::portable(before);
    let b = crate::redact::portable(after);
    crate::plan_diff::diff_for_admitted_pair(
        PlanInput::for_policy(&a, before.policy()),
        before_name,
        PlanInput::for_policy(&b, after.policy()),
        after_name,
        ScenarioCatalogs::default(),
    )
}
