use culprit_model::plan::PlanProducerFields;
use culprit_model::{EngineId, OwnerVisitor, OwnerWalkResult};

/// Report native producer claims even when Showplan leaves are placed on a foreign portable root.
pub fn claim_portable_plan(
    fields: &PlanProducerFields<'_>,
    visitor: &mut OwnerVisitor<'_, EngineId>,
) -> OwnerWalkResult {
    if fields.has_showplan_fields() {
        visitor.claim(&crate::ID)?;
    }
    let plan = fields.plan();
    if let Some(recorded) = plan.facts.statement_hints
        && (recorded == Default::default() || super::sql::statement_hints(plan) != Some(recorded))
    {
        return Err(culprit_model::OwnerWalkError::InvalidContext);
    }
    Ok(())
}
