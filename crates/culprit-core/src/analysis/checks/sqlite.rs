//! Bind file and application log diagnoses to their original scan.

use super::context::CheckContext;
use crate::{Finding, SnapshotDraft};
use culprit_check_kit::Check;
use culprit_model::Result;
use culprit_sqlite_knowledge::checks::diagnoses::{self, LOG_ERRORS, WAL};

check!(WalCheck: WAL, kit = wal, observes = has_wal_measurement);
check!(LoggedErrorsCheck: LOG_ERRORS, kit = logged_errors, observes = has_log_failures);

fn has_wal_measurement(snapshot: &SnapshotDraft) -> bool {
    crate::facts::sqlite::file_health(snapshot).is_some_and(|sample| sample.wal_bytes.is_some())
}

fn has_log_failures(snapshot: &SnapshotDraft) -> bool {
    snapshot.log_failures().next().is_some()
}

fn bind_wal(snapshot: &SnapshotDraft) -> Result<impl Check + '_> {
    Ok(diagnoses::bind_wal(snapshot.section_origin()?, crate::facts::sqlite::file_health(snapshot)))
}

fn bind_errors(snapshot: &SnapshotDraft) -> Result<impl Check + '_> {
    Ok(diagnoses::bind_logged_errors(snapshot.section_origin()?, snapshot.log_failures().collect()))
}

fn wal(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&bind_wal(context.source.wire())?)
}

fn logged_errors(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&bind_errors(context.source.wire())?)
}

#[cfg(test)]
mod tests;
