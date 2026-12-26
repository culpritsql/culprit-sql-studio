//! The exact selected catalog population remains independent of index health, pressure and physical-stats claims.

use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::{CapturedOperationalRead, CollectionDescription},
};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::facts::selected::SelectedRead;
use culprit_mssql::{columnstore_rowgroups::ColumnstoreRowgroupReport, facts::selected};

use crate::evidence::OperationalRows;

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<ColumnstoreRowgroupReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    explain_rows(&read.description, read.observations.iter(), read.read_complete)
}

pub fn explain(evidence: OperationalRows<'_>) -> Result<ColumnstoreRowgroupReport> {
    explain_rows(evidence.source, evidence.observations.iter().copied(), evidence.read_complete)
}

fn explain_rows<'a>(
    source: &CollectionDescription,
    observations: impl Iterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<ColumnstoreRowgroupReport> {
    let SelectedRead::ColumnstoreRowgroups(read) = selected::selected_read(source)? else {
        return Err(locate_error!(invalid()));
    };
    let points = observations.map(|row| match &row.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlColumnstoreRowgroup(point))) if row.is_valid() => {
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
