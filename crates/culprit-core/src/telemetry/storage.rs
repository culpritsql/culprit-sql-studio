//! Supply the admitted source context and concrete storage payloads to SQL Server.
use super::{CollectionDescription, PagedCaptureHeader, Result, SnapshotDataset, SourceObservation};
use culprit_model::error_detail::CollectionStop;
#[cfg(test)]
use culprit_model::{FileKind, StateSourceCoverage};
use culprit_mssql::resources::space::read::{
    StorageCapture, StorageEvidence, StorageObservationRow, StorageRow, StorageSource,
};
use culprit_protocol::CollectionTarget;
#[cfg(test)]
use culprit_protocol::ObservationReadContext;

pub type StorageRead = culprit_mssql::resources::space::read::StorageRead<crate::Observation>;
impl StorageSource for CollectionDescription {
    fn opening_storage_window(&self) -> Option<(&CollectionTarget, &str)> {
        let header = match &self.observation {
            SourceObservation::PagedSnapshot { snapshot, header: None, scope: None }
            | SourceObservation::PagedSnapshot {
                snapshot,
                header: Some(PagedCaptureHeader::SourceRead(_)),
                scope: Some(_),
            } => snapshot,
            _ => return None,
        };
        (header.dataset == SnapshotDataset::Operational && header.is_valid() && self.partition_is_consistent())
            .then_some((&self.target, header.observed_from.as_str()))
    }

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

#[cfg(test)]
mod tests;
