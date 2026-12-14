//! Bind file and application log diagnoses to their original scan.

use super::context::CheckContext;
use crate::analysis::evidence::Requirement;
use crate::{Finding, SnapshotDraft};
use culprit_check_kit::Check;
use culprit_model::{Result, finding::CheckInfo};
use culprit_sqlite_knowledge::checks::diagnoses::{self, LOG_ERRORS, WAL};

fn wal_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    WAL.info(engines.roster().engines(), diagnoses::wal_title(), diagnoses::wal_description())
}

fn logged_errors_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    LOG_ERRORS.info(
        engines.roster().engines(),
        diagnoses::logged_errors_title(),
        diagnoses::logged_errors_description(),
    )
}

check!(WalCheck: wal_info, kit = wal,
    evidence = &[Requirement::ObservedFn(
        |snapshot| crate::facts::sqlite::file_health(snapshot).is_some_and(|sample| sample.wal_bytes.is_some()),
        diagnoses::WAL_EVIDENCE_SOURCES,
    )],
);
check!(LoggedErrorsCheck: logged_errors_info, kit = logged_errors,
    evidence = &[Requirement::ObservedFn(|snapshot| snapshot.log_failures().next().is_some(), &[])],
);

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
