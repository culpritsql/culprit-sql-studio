//! The exact selected catalog population remains independent of index health, pressure and physical-stats claims.

use crate::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::columnstore_rowgroups::ColumnstoreRowgroupReport;

pub struct ColumnstoreRowgroupEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [&'a crate::Observation],
    pub read_complete: bool,
}
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<ColumnstoreRowgroupReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    explain(ColumnstoreRowgroupEvidence {
        source: &read.description,
        observations: &read.observations.iter().collect::<Vec<_>>(),
        read_complete: read.read_complete,
    })
}
pub fn explain(evidence: ColumnstoreRowgroupEvidence<'_>) -> Result<ColumnstoreRowgroupReport> {
    let (context, target, index_type, coverage) = qualified_columnstore_original(evidence.source)?;
    let observations = evidence
        .observations
        .iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlColumnstoreRowgroup(point),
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
    culprit_mssql::columnstore_rowgroups::explain(
        context,
        target,
        index_type,
        coverage,
        observations,
        evidence.read_complete,
    )
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
