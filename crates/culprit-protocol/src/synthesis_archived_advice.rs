//! Retained plan advice needs independently established current prerequisites before exposing executable changes.
use culprit_model::plan::{NativePlanFacts, PlanWire};

pub(crate) fn withhold_plan_sql<F: NativePlanFacts>(plan: &mut PlanWire<F>) -> bool {
    let mut changed = false;
    plan.edit_portable(|plan| {
        for insight in plan.insights.as_mut().into_iter().flat_map(|insights| &mut insights.items) {
            changed |= insight.fix_sql.take().is_some();
        }
        Ok(())
    })
    .expect("withholding advice preserves the plan shape");
    changed
}
