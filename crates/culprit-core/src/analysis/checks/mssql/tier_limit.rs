//! Register the SQL Server owner's tier limit diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_mssql::pressure_checks::tier_limit::TierLimitDiagnosis;

check!(TierLimitCheck: culprit_mssql::pressure_checks::tier_limit::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&TierLimitDiagnosis)
}

#[cfg(test)]
pub(crate) fn tier_limit(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&TierLimitCheck, snapshot)
}
