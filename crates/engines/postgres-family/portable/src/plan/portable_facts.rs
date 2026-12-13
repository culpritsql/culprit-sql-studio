//! Producer claims on portable facts shared by the PostgreSQL wire-plan family.

use culprit_model::{
    EngineId, OwnerVisitor, OwnerWalkResult,
    plan::{PlanNode, PortablePlan},
};

pub const SHARED_PLAN_FIELDS: &[&str] = &["jit_time_ms", "trigger_timings"];
pub const SHARED_OPERATOR_FIELDS: &[&str] = &[
    "estimated_rows_per_process",
    "disk_usage_kb",
    "sort_space_kb",
    "rows_removed_by_recheck",
    "rows_removed_by_filter",
    "io_read_ms",
    "io_write_ms",
    "wal_bytes",
    "hash_batches",
    "hash_aggregate_batches",
    "workers_planned",
    "workers_launched",
    "sort_on_disk",
    "join_filter",
    "subplan_name",
    "aggregate_strategy",
    "parent_relationship",
];

pub fn claim_portable_plan(plan: &PortablePlan, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
    if plan.facts.jit_time_ms.is_some()
        || !plan.facts.trigger_timings.is_empty()
        || has_shared_operator_facts(&plan.root)
    {
        visitor.check_context(|id| matches!(id.as_str(), "postgres" | "yugabyte"))?;
    }
    Ok(())
}

fn has_shared_operator_facts(node: &PlanNode) -> bool {
    let facts = &node.facts;
    facts.estimated_rows_per_process.is_some()
        || facts.disk_usage_kb.is_some()
        || facts.sort_space_kb.is_some()
        || facts.rows_removed_by_recheck.is_some()
        || facts.rows_removed_by_filter.is_some()
        || facts.io_read_ms.is_some()
        || facts.io_write_ms.is_some()
        || facts.wal_bytes.is_some()
        || facts.hash_batches.is_some()
        || facts.hash_aggregate_batches.is_some()
        || facts.workers_planned.is_some()
        || facts.workers_launched.is_some()
        || facts.sort_on_disk.is_some()
        || facts.join_filter.is_some()
        || facts.subplan_name.is_some()
        || facts.aggregate_strategy.is_some()
        || facts.parent_relationship.is_some()
        || node.children.iter().any(has_shared_operator_facts)
}
