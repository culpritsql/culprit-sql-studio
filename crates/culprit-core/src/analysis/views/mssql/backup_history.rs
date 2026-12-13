//! One original-source backup interpretation. Retained records establish neither recovery readiness nor query cause.

use crate::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::backup_history::BackupHistoryReport;

pub struct BackupHistoryEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [&'a crate::Observation],
    pub read_complete: bool,
}
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<BackupHistoryReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    explain(BackupHistoryEvidence {
        source: &read.description,
        observations: &read.observations.iter().collect::<Vec<_>>(),
        read_complete: read.read_complete,
    })
}
pub fn explain(evidence: BackupHistoryEvidence<'_>) -> Result<BackupHistoryReport> {
    let (context, scope, coverage) = qualified_backup_original(evidence.source)?;
    let observations = evidence
        .observations
        .iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlBackupHistory(point),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            if !row.is_valid() {
                return Err(locate_error!(invalid()));
            }
            Ok((row.key.as_str(), point.as_ref()))
        })
        .collect::<Result<Vec<_>>>()?;
    culprit_mssql::backup_history::explain(context, scope, coverage, observations, evidence.read_complete)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;
