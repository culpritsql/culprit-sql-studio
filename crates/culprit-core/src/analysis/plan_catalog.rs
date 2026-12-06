//! Plan enrichment boundary: binds engine-supplied `AnalysisPolicies` to `culprit_checks::plan_catalog`.

use crate::plan::Plan;
use culprit_check_kit::engine_policy::AnalysisPolicies;
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_checks::plan_catalog::{CatalogColumn, CatalogIndex, CatalogTable, apply_index_methods};
use culprit_checks::plan_catalog::{CatalogContext, mark_table_indexes_for};
use culprit_model::EngineId;
use std::collections::HashMap;

/// The recorded operation is authoritative when an engine captures its internal scan/sort instead of the
/// enclosing statistics-maintenance statement. A user SELECT with a similar shape establishes no maintenance operation.
pub fn statistics_maintenance_note(engine: EngineId, statement: &str) -> Option<String> {
    statistics_maintenance_note_with(engine, statement, crate::engines::builtin_analysis_policies())
}

pub fn statistics_maintenance_note_with(
    engine: EngineId,
    statement: &str,
    policies: &AnalysisPolicies,
) -> Option<String> {
    policies
        .plan_for_id(&engine)
        .statistics_maintenance_operation(statement)
        .map(|_| crate::t!("insight.note.statistics_maintenance"))
}

/// Mark a statement under the admitted owner of the plan it describes.
/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn mark_query_in(plan: &mut Plan, statement: &str, policy: crate::PlanPolicy) -> crate::Result<()> {
    mark_query_with(plan, statement, policy, crate::engines::builtin_analysis_policies())
}

pub fn mark_query_with(
    plan: &mut Plan,
    statement: &str,
    policy: crate::PlanPolicy,
    policies: &AnalysisPolicies,
) -> crate::Result<()> {
    let owner = crate::engines::PlanView::open(plan, policy)?.id();
    mark_query_for(plan, statement, &owner, policies);
    Ok(())
}

fn mark_query_for(plan: &mut Plan, statement: &str, owner: &EngineId, policies: &AnalysisPolicies) {
    let operation = policies.plan_for_id(owner).statistics_maintenance_operation(statement);
    culprit_checks::plan_catalog::mark_statistics_maintenance(plan, operation);
}

mod snapshot;
pub use snapshot::{
    compare_catalog_in, mark_changed_columns, mark_plan_in, mark_possible_keys, mark_report_plan_in, mark_snapshot_in,
    mark_snapshot_index_kinds, mark_snapshot_keys, mark_snapshot_keys_in,
};

fn apply_catalog_for(plan: &mut Plan, context: CatalogContext<'_>, policy: crate::PlanPolicy) {
    culprit_checks::plan_catalog::apply_catalog_for(plan, context, policy);
}

/// Recompute catalog-backed conversion context. A qualified operand never inherits another schema's column type.
pub fn apply_changed_columns(plan: &mut Plan, columns: &[CatalogColumn<'_>]) {
    apply_changed_columns_with(plan, columns, crate::engines::builtin_analysis_policies());
}

pub fn apply_changed_columns_with(plan: &mut Plan, columns: &[CatalogColumn<'_>], policies: &AnalysisPolicies) {
    let owner = plan.engine.clone();
    if policies.plan_for_id(&owner).checks_changed_columns {
        culprit_checks::plan_catalog::apply_changed_columns(plan, columns);
    }
}

/// Some engines name a scan's possible keys without their columns. Name each with its key columns from the catalog, so
/// an index on the filtered column can be told from one on the join column when the plan rule reads the resulting
/// column facts. A key the catalog doesn't show, or shows on two tables of that name, leaves the scan unmarked.
pub fn apply_possible_keys(plan: &mut Plan, indexes: &[CatalogIndex<'_>]) {
    let owner = plan.engine.clone();
    apply_possible_keys_for(plan, indexes, &owner, crate::engines::builtin_analysis_policies());
}

fn apply_possible_keys_for(
    plan: &mut Plan,
    indexes: &[CatalogIndex<'_>],
    owner: &EngineId,
    policies: &AnalysisPolicies,
) {
    if policies.plan_for_id(owner).expands_possible_keys {
        culprit_checks::plan_catalog::apply_possible_keys(plan, indexes);
    }
}
