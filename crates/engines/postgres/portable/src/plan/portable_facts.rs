//! PostgreSQL heap measurements are narrower than the shared JSON EXPLAIN facts.

use culprit_model::{
    EngineId, OwnerVisitor, OwnerWalkResult,
    plan::{PlanNode, PortablePlan},
};

pub const POSTGRES_ONLY: &[&str] = &["heap_fetches", "lossy_heap_blocks", "exact_heap_blocks"];

pub fn claim_portable_plan(plan: &PortablePlan, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
    if has_heap_measurements(&plan.root) {
        visitor.claim(&crate::ID)?;
    }
    Ok(())
}

fn has_heap_measurements(node: &PlanNode) -> bool {
    let facts = &node.facts;
    facts.heap_fetches.is_some()
        || facts.lossy_heap_blocks.is_some()
        || facts.exact_heap_blocks.is_some()
        || node.children.iter().any(has_heap_measurements)
}
