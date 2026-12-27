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
    let Some(inputs) = hooks.and_then(|hooks| hooks.runtime_inputs.as_ref()) else { return Ok(None) };
    let [before, after] = [before, after].map(|plan| (plan.portable(), plan.native()));
    Ok(Some(NativeRuntimeInputPair::new(inputs, before, after)))
}

pub(crate) fn compare_redacted_in(
    before: PlanInput<'_>,
    before_name: &str,
    after: PlanInput<'_>,
    after_name: &str,
    catalogs: ScenarioCatalogs<'_>,
    native: Option<NativeRuntimeInputPair<'_>>,
) -> PlanDiff {
    if let Some(pair) = native {
        return compare_native_pair_for(pair, before_name, after_name, catalogs, [before, after]);
    }
    crate::plan_diff::redacted_diff(before, before_name, after, after_name, catalogs)
}
