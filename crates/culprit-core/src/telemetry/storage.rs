//! Exact storage points keep allocation populations separate from a visible database-file census.
#[cfg(test)]
export_bindings!(StoragePointRef, StorageRead,);

use super::{
    CollectionDescription, Deserialize, Error, OperationalSpace, PagedCaptureHeader, Result, Serialize,
    SnapshotDataset, SourceObservation, TS,
};
#[cfg(test)]
use culprit_model::FileKind;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::ObservationBounds};
use culprit_protocol::{CollectionTarget, ObservationReadContext};

pub use culprit_mssql::resources::space::StoragePopulation;
use culprit_mssql::resources::space::read::{self as storage, StorageObservationRow, StorageRow};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct StoragePointRef {
    pub source: String,
    pub key: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct StorageRead {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<crate::Observation>,
    pub read_complete: bool,
}
impl StorageRead {
    pub fn from_source(
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> Result<Self> {
        let header = source.observation.snapshot().ok_or_else(|| culprit_model::locate_error!(storage_invalid()))?;
        if header.dataset != SnapshotDataset::Operational {
            return Err(culprit_model::locate_error!(storage_invalid()));
        }
        let sources = header.sources.iter().filter(|source| Self::recognizes(&source.source)).cloned().collect();
        let observations = observations.into_iter().filter(|row| Self::recognizes(&row.source)).collect();
        let read = Self {
            target: source.target.clone(),
            context: ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) },
            sources,
            observations,
            read_complete,
        };
        read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(storage_invalid()))
    }
    pub fn recognizes(source: &str) -> bool {
        storage::recognizes(source)
    }

    pub fn is_valid(&self) -> bool {
        let observations =
            self.observations.iter().map(|point| if point.is_valid() { point.storage_row() } else { None });
        storage::is_valid(&self.target, &self.context, &self.sources, observations, self.read_complete)
    }

    pub fn space(&self, reference: &StoragePointRef) -> Option<&OperationalSpace> {
        if !self.is_valid() {
            return None;
        }
        let row = self.observations.iter().find(|row| row.source == reference.source && row.key == reference.key)?;
        let crate::ObservationBody::OperationalSpace(space) = &row.body else { return None };
        Some(space)
    }
}
impl crate::Observation {
    pub(crate) fn storage_row(&self) -> Option<StorageObservationRow<'_>> {
        let row = match &self.body {
            crate::ObservationBody::OperationalSpace(space) => StorageRow::OperationalSpace(space),
            body => StorageRow::DatabaseFile(body.database_file()?),
        };
        Some(StorageObservationRow { source: &self.source, key: &self.key, row })
    }
}

pub(in crate::telemetry) fn storage_invalid() -> Error {
    CollectionStop::InvalidPage.error()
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
