//! Qualify indexable lock-wait attribution with the admitted grammar and native timing source.

use crate::{Finding, analysis::checks::context::CheckContext};
use culprit_mysql_knowledge::checks::{ROW_LOCK_WAITS, RowLockWaitsDiagnosis, metadata_lock_waits as metadata};

check!(RowLockWaitsCheck: ROW_LOCK_WAITS, kit = run);
check!(MetadataLockWaitsCheck: metadata::DECLARATION, kit = run_metadata);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&RowLockWaitsDiagnosis)
}

fn run_metadata(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&metadata::MetadataLockWaitsDiagnosis)
}

#[cfg(test)]
pub(crate) fn row_lock_waits(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&RowLockWaitsCheck, snapshot)
}
