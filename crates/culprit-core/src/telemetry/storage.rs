//! Exact storage points keep allocation populations separate from a visible database-file census.
use super::*;
use crate::{FileKind, FileScope};

const MAX_STORAGE_SOURCES: usize = 3;
const MAX_STORAGE_RETAINED_ROWS: usize = 30_000;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum StoragePopulation {
    DatabaseTransactionLog,
    WritableOnlineDataFilegroups,
    SharedTempdbDataFiles,
    SharedTempdbTransactionLog,
}
impl StoragePopulation {
    pub fn matches(self, kind: FileKind, scope: FileScope) -> bool {
        matches!(
            (self, kind, scope),
            (Self::DatabaseTransactionLog, FileKind::Log, FileScope::Database)
                | (Self::WritableOnlineDataFilegroups, FileKind::Data, FileScope::Database)
                | (Self::SharedTempdbDataFiles, FileKind::Temp, FileScope::Server)
                | (Self::SharedTempdbTransactionLog, FileKind::Log, FileScope::Server)
        )
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct StoragePointRef {
    pub source: String,
    pub key: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum StorageFileSizeBasis {
    Allocated,
    ContainerUsed,
    SnapshotMaximum,
    Unknown,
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
            context: ObservationReadContext::Native { context: Box::new(NativeReadContext::from_snapshot(source)?) },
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
                    let Some(pair) = super::mssql::database_file_observation(body, &self.target) else {
                        return false;
                    };
                    pair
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
pub(crate) fn storage_time(at: &str) -> bool {
    at.len() <= 64 && ObservationBounds::new(at, at).is_some()
}
pub(crate) fn storage_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 512
}
pub(in crate::telemetry) fn storage_positive(value: &str) -> bool {
    value.parse::<u32>().is_ok_and(|v| v > 0 && v.to_string() == value)
}
pub(in crate::telemetry) fn storage_native_code(value: &str) -> Option<u8> {
    value.parse::<u8>().ok().filter(|code| code.to_string() == value)
}
pub(in crate::telemetry) fn storage_invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

impl OperationalSpace {
    pub fn is_valid(&self) -> bool {
        let name = |value: &str| value.len() <= 2048;
        self.population.matches(self.kind, self.scope)
            && storage_time(&self.observed_at)
            && self.database.as_deref().is_none_or(storage_name)
            && self.native_name.as_deref().is_none_or(name)
            && self.reuse_wait.as_deref().is_none_or(name)
            && [&self.total_bytes, &self.used_bytes, &self.limit_bytes]
                .into_iter()
                .all(|value| value.as_deref().is_none_or(valid_counter))
            && self.parts.len() <= 16
            && self.parts.iter().all(|part| part.bytes.as_deref().is_none_or(valid_counter))
            && self
                .parts
                .iter()
                .enumerate()
                .all(|(index, part)| !self.parts[..index].iter().any(|previous| previous.kind == part.kind))
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        if self.population == StoragePopulation::SharedTempdbTransactionLog {
            source == crate::source_id::LOG_CAPACITY
        } else {
            self.is_valid()
        }
    }

    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        if self.population == StoragePopulation::SharedTempdbTransactionLog
            && !NativeReadContext::from_snapshot(source)
                .is_ok_and(|context| self.has_shared_tempdb_log_owner(Some(&context)))
        {
            return false;
        }
        storage_scope_fits_source(source, &self.observed_at, self.database.as_deref())
    }

    fn has_shared_tempdb_log_owner(&self, context: Option<&NativeReadContext>) -> bool {
        self.database.is_none()
            && self.parts.is_empty()
            && context.is_some_and(super::mssql::is_shared_tempdb_log_owner)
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
                && NativeReadContext::from_snapshot(source).is_ok_and(|context| {
                    ObservationBounds::new(&context.observed_from, &context.observed_until)
                        .is_some_and(|bounds| bounds.contains(at))
                })
        }
    }
}

#[cfg(test)]
mod tests;
