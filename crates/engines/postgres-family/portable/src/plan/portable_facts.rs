//! Producer claims on portable facts shared by the PostgreSQL wire-plan family.

use culprit_model::{EngineId, OwnerVisitor, OwnerWalkResult, plan::PlanProducerFields};

pub fn claim_portable_plan(
    fields: &PlanProducerFields<'_>,
    visitor: &mut OwnerVisitor<'_, EngineId>,
) -> OwnerWalkResult {
    if fields.has_json_explain_fields() {
        visitor.check_context(|id| matches!(id.as_str(), "postgres" | "yugabyte"))?;
    }
    Ok(())
}
