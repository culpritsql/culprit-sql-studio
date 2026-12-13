//! Supply the admitted source context and concrete storage payloads to SQL Server.
use super::{CollectionDescription, PagedCaptureHeader, Result, SnapshotDataset, SourceObservation};
#[cfg(test)]
use culprit_model::{FileKind, StateSourceCoverage};
use culprit_model::{error_detail::CollectionStop, time::ObservationBounds};
use culprit_mssql::resources::space::{
    OperationalSpace,
    read::{StorageCapture, StorageEvidence, StorageObservationRow, StorageRow, StorageSource},
};
#[cfg(test)]
use culprit_protocol::{CollectionTarget, ObservationReadContext};

pub type StorageRead = culprit_mssql::resources::space::read::StorageRead<crate::Observation>;
impl StorageSource for CollectionDescription {
    fn storage_capture(&self) -> Result<StorageCapture<'_>> {
        let snapshot = self
            .observation
            .snapshot()
            .filter(|header| header.dataset == SnapshotDataset::Operational)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(StorageCapture { target: &self.target, context: self.snapshot_read_context()?, sources: &snapshot.sources })
    }
}
impl StorageEvidence for crate::Observation {
    fn storage_row(&self) -> Option<StorageObservationRow<'_>> {
        let row = match &self.body {
            crate::ObservationBody::OperationalSpace(space) => StorageRow::OperationalSpace(space),
            body => StorageRow::DatabaseFile(body.database_file()?),
        };
        Some(StorageObservationRow { source: &self.source, key: &self.key, row })
    }
}

/// Check the retained SQL Server space against its enclosing capture description.
pub trait OperationalSpaceExt {
    fn fits_source(&self, source: &CollectionDescription) -> bool;
}

impl OperationalSpaceExt for OperationalSpace {
    fn fits_source(&self, source: &CollectionDescription) -> bool {
        storage_scope_fits_source(source, StorageRow::OperationalSpace(self))
    }
}

pub(in crate::telemetry) fn storage_scope_fits_source(source: &CollectionDescription, row: StorageRow<'_>) -> bool {
    match &source.observation {
        SourceObservation::PagedSnapshot { snapshot: header, header: None, scope: None }
        | SourceObservation::PagedSnapshot {
            snapshot: header,
            header: Some(PagedCaptureHeader::SourceRead(_)),
            scope: Some(_),
        } => {
            // Acquisition has only a declared lower bound. The final closed description must admit every row
            // again before publication; accepting this point does not establish completion or an end clock.
            header.dataset == SnapshotDataset::Operational
                && header.is_valid()
                && source.partition_is_consistent()
                && row.fits_owner(&source.target, None)
                && ObservationBounds::new(&header.observed_from, row.observed_at()).is_some()
        }
        _ => {
            source.observation.snapshot().is_some_and(|header| header.dataset == SnapshotDataset::Operational)
                && source.snapshot_read_context().is_ok_and(|context| {
                    row.fits_owner(&source.target, Some(&context))
                        && ObservationBounds::new(&context.observed_from, &context.observed_until)
                            .is_some_and(|bounds| bounds.contains(row.observed_at()))
                })
        }
    }
}

#[cfg(test)]
mod tests;
