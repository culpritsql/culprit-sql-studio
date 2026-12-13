use culprit_model::plan::{PlanWarning, PortablePlan};
use culprit_model::plan_facts::{RelationalInputKind, RelationalInputProvenance};
use culprit_model::{EngineId, OwnerVisitor, OwnerWalkResult};

/// Report native producer claims even when Showplan leaves are placed on a foreign portable root.
pub fn claim_portable_plan(plan: &PortablePlan, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
    let facts = &plan.facts;
    if has_showplan_warning(&plan.warnings)
        || !plan.index_hints.is_empty()
        || !facts.conversions.is_empty()
        || !facts.changed_columns.is_empty()
        || facts.parameter_context.is_some()
        || facts.memory_grant_feedback.is_some()
        || facts.cardinality_estimator.is_some()
        || facts.cost_threshold_for_parallelism.is_some()
        || facts.server_maxdop.is_some()
        || facts.database_maxdop.is_some()
        || facts.statement_hints.is_some()
        || facts.parallelism_blocker.is_some()
        || facts.optimization_early_abort.is_some()
        || facts.statistics_maintenance.is_some()
        || facts.compiled_parameters.is_some()
        || facts.memory_grant_warning.is_some()
        || facts.query_hash.is_some()
    {
        visitor.claim(&crate::ID)?;
    }
    if let Some(recorded) = facts.statement_hints
        && (recorded == Default::default() || super::sql::statement_hints(plan) != Some(recorded))
    {
        return Err(culprit_model::OwnerWalkError::InvalidContext);
    }
    for node in plan.nodes() {
        let facts = node.facts();
        if has_showplan_warning(&node.warnings)
            || facts.index_spool.is_some()
            || facts.access_rows.is_some()
            || facts.scan_completion.is_some()
            || facts.estimated_cpu_share.is_some()
            || facts.estimated_execution_mode.is_some()
            || facts.actual_execution_mode.is_some()
            || !facts.conversions.is_empty()
            || facts.serial_execution_count.is_some()
            || facts.hash_build_input.is_some()
            || facts.parallel_operator.is_some()
            || facts.estimated_rows_without_goal.is_some()
            || facts.exchange_spill.is_some()
            || facts.many_to_many.is_some()
            || facts.functions_in_seek_only.is_some()
            || !facts.user_functions.is_empty()
            || !facts.columns_without_statistics.is_empty()
            || facts.relational_input.is_some_and(|input| {
                matches!(
                    input.kind,
                    RelationalInputKind::TableValuedParameter | RelationalInputKind::LocalTableVariable
                ) || matches!(
                    input.provenance,
                    RelationalInputProvenance::NativeParameterMetadata | RelationalInputProvenance::NativeDeclaration
                )
            })
        {
            visitor.claim(&crate::ID)?;
        }
    }
    Ok(())
}

fn has_showplan_warning(warnings: &[PlanWarning]) -> bool {
    warnings.iter().any(|warning| matches!(warning, PlanWarning::MissingStatistics | PlanWarning::MemoryGrant))
}
