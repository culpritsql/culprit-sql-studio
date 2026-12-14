//! Register the SQL Server owner's tier limit diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_model::finding::CheckInfo;
use culprit_model::t;
use culprit_mssql::pressure_checks::tier_limit::TierLimitDiagnosis;

pub fn tier_limit_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_mssql::pressure_checks::tier_limit::DECLARATION.info(
        engines.roster().engines(),
        t!("check.tier_limit.info.title"),
        t!("check.tier_limit.info.description"),
    )
}

check!(
    TierLimitCheck: tier_limit_info,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&TierLimitDiagnosis)
}

#[cfg(test)]
pub(crate) fn tier_limit(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&TierLimitCheck, snapshot)
}
