//! Plan enrichment boundary: binds Core's engine-specific catalog rules to `culprit_checks::plan_catalog`.

use crate::engines::ids;
use crate::plan::Plan;
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_checks::plan_catalog::{
    CHANGED_SINCE_CAPTURE, COST_THRESHOLD, CatalogColumn, CatalogIndex, CatalogTable, DATABASE_MAXDOP, LIMIT_ROWS,
    SERVER_MAXDOP, TABLE_GONE, TABLE_INDEXES, apply_index_methods,
};
use culprit_checks::plan_catalog::{CatalogContext, mark_table_indexes_for};
use culprit_model::EngineId;
use std::collections::HashMap;

/// The recorded operation is authoritative when SQL Server captures its internal SELECT/sort instead of the
/// enclosing UPDATE STATISTICS. A user SELECT with a similar shape establishes no maintenance operation.
pub fn statistics_maintenance_note(engine: EngineId, statement: &str) -> Option<String> {
    maintains_statistics(&engine, statement).then(|| crate::t!("insight.note.statistics_maintenance"))
}

/// Whether `statement` is SQL Server's UPDATE STATISTICS: the one test behind [`statistics_maintenance_note`].
fn maintains_statistics(engine: &EngineId, statement: &str) -> bool {
    engine == &ids::MSSQL && crate::sql::mssql_statistics_target(statement).is_some()
}

/// Mark a statement under the admitted owner of the plan it describes.
/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn mark_query_in(plan: &mut Plan, statement: &str, policy: crate::PlanPolicy) -> crate::Result<()> {
    let owner = crate::engines::PlanView::open(plan, policy)?.id();
    mark_query_for(plan, statement, &owner);
    Ok(())
}

fn mark_query_for(plan: &mut Plan, statement: &str, owner: &EngineId) {
    let operation = maintains_statistics(owner, statement)
        .then_some(culprit_mssql_portable::plan::STATISTICS_MAINTENANCE_OPERATION);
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
    let owner = plan.engine.clone();
    if owner == ids::MSSQL {
        culprit_checks::plan_catalog::apply_changed_columns(plan, columns);
    }
}

/// MySQL names a scan's possible keys without their columns. Name each with its key columns from the catalog, so an
/// index on the filtered column can be told from one on the join column when the plan rule reads the resulting column facts.
/// A key the catalog doesn't show, or shows on two tables of that name, leaves the scan unmarked.
pub fn apply_possible_keys(plan: &mut Plan, indexes: &[CatalogIndex<'_>]) {
    let owner = plan.engine.clone();
    apply_possible_keys_for(plan, indexes, &owner);
}

fn apply_possible_keys_for(plan: &mut Plan, indexes: &[CatalogIndex<'_>], owner: &EngineId) {
    if owner == &ids::MYSQL {
        culprit_checks::plan_catalog::apply_possible_keys(plan, indexes);
    }
}
