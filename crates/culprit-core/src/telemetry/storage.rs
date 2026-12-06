//! Exact storage points keep allocation populations separate from a visible database-file census.
use super::{
    CollectionDescription, CollectionStop, CollectionTarget, Deserialize, Error, ObservationBounds,
    ObservationReadContext, OperationalSpace, PagedCaptureHeader, Result, Serialize, SnapshotDataset,
    SourceObservation, StateSourceCoverage, TS,
};
#[cfg(test)]
use crate::FileKind;

const MAX_STORAGE_SOURCES: usize = 3;
const MAX_STORAGE_RETAINED_ROWS: usize = 30_000;

pub use culprit_mssql::resources::space::StoragePopulation;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct StoragePointRef {
    pub source: String,
    pub key: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
        let header = source.observation.snapshot().ok_or_else(|| crate::locate_error!(storage_invalid()))?;
        if header.dataset != SnapshotDataset::Operational {
            return Err(crate::locate_error!(storage_invalid()));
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
        read.is_valid().then_some(read).ok_or_else(|| crate::locate_error!(storage_invalid()))
    }
    pub fn recognizes(source: &str) -> bool {
        matches!(
            source,
            crate::source_id::LOG_CAPACITY | crate::source_id::FILE_CAPACITY | crate::source_id::TEMP_CAPACITY
        )
    }
    pub fn is_valid(&self) -> bool {
        if !self.target.is_valid()
            || !self.context.is_valid()
            || self.sources.is_empty()
            || self.sources.len() > MAX_STORAGE_SOURCES
            || self.observations.len() > MAX_STORAGE_RETAINED_ROWS
            || self.context.native().is_some_and(|context| context.target != self.target)
        {
            return false;
        }
        let mut sources = std::collections::BTreeSet::new();
        if self.sources.iter().any(|source| {
            !Self::recognizes(&source.source) || !source.is_valid() || !sources.insert(source.source.as_str())
        }) {
            return false;
        }
        let mut keys = std::collections::BTreeSet::new();
        for row in &self.observations {
            if !row.is_valid() || !sources.contains(row.source.as_str()) || !keys.insert((&row.source, &row.key)) {
                return false;
            }
            let (at, database) = match &row.body {
                crate::ObservationBody::OperationalSpace(space) => {
                    if space.population == StoragePopulation::SharedTempdbTransactionLog
                        && (row.source != crate::source_id::LOG_CAPACITY
                            || !space.has_shared_tempdb_log_owner(self.context.native()))
                    {
                        return false;
                    }
                    (space.observed_at.as_str(), space.database.as_deref())
                }
                body => {
                    let Some(file) = body.database_file().filter(|file| file.fits_target(&self.target)) else {
                        return false;
                    };
                    (file.observed_at.as_str(), Some(file.database.as_str()))
                }
            };
            if self.context.native().is_some_and(|context| {
                !ObservationBounds::new(&context.observed_from, &context.observed_until)
                    .is_some_and(|bounds| bounds.contains(at))
            }) {
                return false;
            }
            if database.is_some_and(|database| self.target.database().is_none_or(|target| target.database != database))
            {
                return false;
            }
        }
        self.sources.iter().all(|source| {
            let count = self.observations.iter().filter(|row| row.source == source.source).count() as u32;
            count <= source.records
                && (!self.read_complete || count == source.records)
                && (count == 0 || matches!(source.state, crate::SourceState::Collected | crate::SourceState::Partial))
        })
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
pub(in crate::telemetry) fn storage_invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

/// Check the retained SQL Server space against its enclosing capture description.
pub trait OperationalSpaceExt {
    fn fits_source(&self, source: &CollectionDescription) -> bool;
}

impl OperationalSpaceExt for OperationalSpace {
    fn fits_source(&self, source: &CollectionDescription) -> bool {
        if self.population == StoragePopulation::SharedTempdbTransactionLog
            && !source.snapshot_read_context().is_ok_and(|context| self.has_shared_tempdb_log_owner(Some(&context)))
        {
            return false;
        }
        storage_scope_fits_source(source, &self.observed_at, self.database.as_deref())
    }
}

pub(in crate::telemetry) fn storage_scope_fits_source(
    source: &CollectionDescription,
    at: &str,
    database: Option<&str>,
) -> bool {
    if database.is_some_and(|database| source.target.database().is_none_or(|target| target.database != database)) {
        return false;
    }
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
                && ObservationBounds::new(&header.observed_from, at).is_some()
        }
        _ => {
            source.observation.snapshot().is_some_and(|header| header.dataset == SnapshotDataset::Operational)
                && source.snapshot_read_context().is_ok_and(|context| {
                    ObservationBounds::new(&context.observed_from, &context.observed_until)
                        .is_some_and(|bounds| bounds.contains(at))
                })
        }
    }
}

#[cfg(test)]
mod tests;
