//! Qualify indexable lock-wait attribution with the admitted grammar and native timing source.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;

use culprit_model::resources::signal_id;

use culprit_mysql_knowledge::checks::RowLockWaitsDiagnosis;

check!(
    RowLockWaitsCheck: culprit_mysql_knowledge::checks::ROW_LOCK_WAITS,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(signal_id::ROW_LOCK_AVG), timed_files: false, complete: true
    }],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&RowLockWaitsDiagnosis)
}

#[cfg(test)]
pub(crate) fn row_lock_waits(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&RowLockWaitsCheck, snapshot)
}
