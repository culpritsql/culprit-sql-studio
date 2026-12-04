//! Comparison and redaction over admitted portable plans.

use crate::PlanDiff;
use crate::PlanScope;
use crate::insights::PlanInput;
use crate::plan_compare::{NativeRuntimeInputPair, ScenarioCatalogs, compare_native_pair_for};
use culprit_model::plan::{NativePlanFacts, PlanWire};
use culprit_model::{EngineId, EngineOwners, Result};

/// Both wire operands have already been admitted by this scope.
pub(crate) fn native_inputs<'p, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    before: &'p PlanWire<F>,
    after: &'p PlanWire<F>,
    scope: PlanScope<'_, F, E>,
) -> Result<Option<NativeRuntimeInputPair<'p>>> {
    if before.engine_id() != after.engine_id() {
        return Ok(None);
    }
    let hooks = scope.registration(before.engine_id())?.hooks;
    let Some(compare) = hooks.and_then(|hooks| hooks.compare_runtime_inputs) else { return Ok(None) };
    let a = before.portable();
    let b = after.portable();
    let relation = compare((a, before.native()), (b, after.native()));
    Ok(Some(NativeRuntimeInputPair::from_native(a, b, relation)))
}

pub(crate) fn compare_redacted_in(
    before: PlanInput<'_>,
    before_name: &str,
    after: PlanInput<'_>,
    after_name: &str,
    native: Option<NativeRuntimeInputPair<'_>>,
) -> PlanDiff {
    if let Some(pair) = native {
        return compare_native_pair_for(
            pair,
            before_name,
            after_name,
            ScenarioCatalogs::default(),
            [before.policy(), after.policy()],
        );
    }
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
