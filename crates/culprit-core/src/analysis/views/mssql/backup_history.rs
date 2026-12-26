//! One original-source backup interpretation. Retained records establish neither recovery readiness nor query cause.

use crate::{
    Observation,
    telemetry::{CapturedOperationalRead, CollectionDescription},
};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::facts::selected::SelectedRead;
use culprit_mssql::{backup_history::BackupHistoryReport, facts::selected};

use crate::evidence::OperationalRows;

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<BackupHistoryReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    explain_rows(&read.description, read.observations.iter(), read.read_complete)
}

pub fn explain(evidence: OperationalRows<'_>) -> Result<BackupHistoryReport> {
    explain_rows(evidence.source, evidence.observations.iter().copied(), evidence.read_complete)
}

pub(crate) fn explain_rows<'a>(
    source: &CollectionDescription,
    observations: impl Iterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<BackupHistoryReport> {
    let SelectedRead::BackupHistory(read) = selected::selected_read(source)? else {
        return Err(locate_error!(invalid()));
    };
    read.explain_rows(observations, read_complete)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;
