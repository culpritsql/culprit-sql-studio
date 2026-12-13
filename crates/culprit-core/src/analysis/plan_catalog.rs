//! Plan enrichment boundary: binds engine-supplied `AnalysisPolicies` to `culprit_checks::plan_catalog`.

use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_portable_roster::BuiltinPlan as Plan;

/// Mark the statement under the admitted owner and the caller’s analysis policy registry.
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
