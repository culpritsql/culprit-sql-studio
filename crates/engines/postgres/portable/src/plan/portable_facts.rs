//! PostgreSQL heap measurements are narrower than the shared JSON EXPLAIN facts.

use culprit_model::{EngineId, OwnerVisitor, OwnerWalkResult, plan::PlanProducerFields};

pub fn claim_portable_plan(
    fields: &PlanProducerFields<'_>,
    visitor: &mut OwnerVisitor<'_, EngineId>,
) -> OwnerWalkResult {
    super::family::portable_facts::claim_portable_plan(fields, visitor)?;
    if fields.has_heap_measurements() {
        visitor.claim(&crate::ID)?;
    }
    Ok(())
}
