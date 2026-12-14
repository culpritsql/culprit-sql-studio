//! One original-source backup interpretation. Retained records establish neither recovery readiness nor query cause.

use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::{CapturedOperationalRead, CollectionDescription},
};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::backup_history::BackupHistoryReport;
use culprit_mssql::facts::selected::SelectedRead;

pub struct BackupHistoryEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [&'a Observation],
    pub read_complete: bool,
}
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<BackupHistoryReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    explain_rows(&read.description, read.observations.iter(), read.read_complete)
}

pub fn explain(evidence: BackupHistoryEvidence<'_>) -> Result<BackupHistoryReport> {
    explain_rows(evidence.source, evidence.observations.iter().copied(), evidence.read_complete)
}

pub(crate) fn explain_rows<'a>(
    source: &CollectionDescription,
    observations: impl Iterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<BackupHistoryReport> {
    let SelectedRead::BackupHistory(read) = source.selected_mssql_read()? else {
        return Err(locate_error!(invalid()));
    };
    let points = observations.map(|row| match &row.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlBackupHistory(point))) if row.is_valid() => {
            Ok((row.key.as_str(), point.as_ref()))
        }
        _ => Err(locate_error!(invalid())),
    });
    read.explain(points, read_complete)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;
