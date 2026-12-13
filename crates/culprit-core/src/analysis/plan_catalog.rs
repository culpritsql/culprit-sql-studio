//! Plan enrichment boundary: binds engine-supplied `AnalysisPolicies` to `culprit_checks::plan_catalog`.

use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_checks::plan_catalog::CatalogColumn;
use culprit_model::EngineId;
use culprit_portable_roster::BuiltinPlan as Plan;

/// The recorded operation is authoritative when an engine captures its internal scan/sort instead of the
/// enclosing statistics-maintenance statement. A user SELECT with a similar shape establishes no maintenance operation.
pub fn statistics_maintenance_note(engine: EngineId, statement: &str) -> Option<String> {
    let owner = culprit_portable_roster::builtin_roster().resolve(&engine).ok()?;
    statistics_maintenance_note_for_policy(owner.plan_policy(), statement, crate::engines::builtin_analysis_policies())
}

pub fn statistics_maintenance_note_for_policy(
    policy: culprit_model::PlanPolicy,
    statement: &str,
    policies: &AnalysisPolicies,
) -> Option<String> {
    policies
        .plan_for_policy(policy)
        .statistics_maintenance_operation(statement)
        .map(|_| culprit_model::t!("insight.note.statistics_maintenance"))
}

/// Mark a statement under the admitted owner of the plan it describes.
/// Transitional saved entry retained for callers still moving to checked inputs.
#[doc(hidden)]
pub fn mark_query_in(
    plan: &mut Plan,
    statement: &str,
    policy: culprit_model::PlanPolicy,
) -> culprit_model::error::Result<()> {
    mark_query_with(plan, statement, policy, crate::engines::builtin_analysis_policies())
}

pub fn mark_query_with(
    plan: &mut Plan,
    statement: &str,
    policy: culprit_model::PlanPolicy,
    policies: &AnalysisPolicies,
) -> culprit_model::error::Result<()> {
    let _ = crate::engines::PlanView::open(plan, policy)?;
    mark_query_for(plan, statement, policy, policies);
    Ok(())
}

fn mark_query_for(plan: &mut Plan, statement: &str, policy: culprit_model::PlanPolicy, policies: &AnalysisPolicies) {
    let operation = policies.plan_for_policy(policy).statistics_maintenance_operation(statement);
    culprit_checks::plan_catalog::mark_statistics_maintenance(plan, operation);
}

mod snapshot;
pub use snapshot::{
    compare_catalog_in, mark_plan_in, mark_report_plan_in, mark_snapshot_in, mark_snapshot_index_kinds,
    mark_snapshot_keys_in,
};

/// Recompute catalog-backed conversion context. A qualified operand never inherits another schema's column type.
pub fn apply_changed_columns(plan: &mut Plan, columns: &[CatalogColumn<'_>]) {
    let Ok(owner) = culprit_portable_roster::builtin_roster().resolve(&plan.engine) else { return };
    apply_changed_columns_with(plan, columns, owner.plan_policy(), crate::engines::builtin_analysis_policies());
}

pub fn apply_changed_columns_with(
    plan: &mut Plan,
    columns: &[CatalogColumn<'_>],
    policy: culprit_model::PlanPolicy,
    policies: &AnalysisPolicies,
) {
    if policies.plan_for_policy(policy).checks_changed_columns {
        culprit_checks::plan_catalog::apply_changed_columns(plan, columns);
    }
}
