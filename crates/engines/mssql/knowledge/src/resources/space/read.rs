//! A SQL Server storage read binds original measurements to their declared populations.
//! The caller admits each typed observation envelope before lending its native point.
use super::{OperationalSpace, StoragePopulation};
use crate::facts::snapshot::SnapshotSample;
use crate::{pressure_checks::allocation::CAPACITY_SOURCES, resources::files::MssqlDatabaseFile};
use culprit_model::{ObservationBounds, SourceState, StateSourceCoverage};
use culprit_model::{
    Result,
    resources::{SpaceUsage, StoragePointRef},
};
use culprit_protocol::CollectionStop;
use culprit_protocol::{CollectionTarget, NativeReadContext, ObservationReadContext};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

const MAX_STORAGE_RETAINED_ROWS: usize = 30_000;

pub trait StorageEvidence: SnapshotSample {
    fn storage_row(&self) -> Option<StorageObservationRow<'_>>;
}

pub struct StorageCapture<'a> {
    pub target: &'a CollectionTarget,
    pub context: NativeReadContext,
    pub sources: &'a [StateSourceCoverage],
}

pub trait StorageSource {
    /// An acquisition page can prove a lower clock bound, but never a complete read.
    fn opening_storage_window(&self) -> Option<(&CollectionTarget, &str)>;
    fn storage_capture(&self) -> Result<StorageCapture<'_>>;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StorageRead<Row> {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<Row>,
    pub read_complete: bool,
}
impl<Row: StorageEvidence> StorageRead<Row> {
    pub fn from_source(source: &impl StorageSource, observations: Vec<Row>, read_complete: bool) -> Result<Self> {
        let storage = observations.into_iter().filter(Self::is_storage).collect();
        Self::selected(source, storage, read_complete)
    }

    /// Retain the native storage population without copying unrelated operational rows.
    pub fn from_borrowed<'a>(
        source: &impl StorageSource,
        observations: impl IntoIterator<Item = &'a Row>,
        read_complete: bool,
    ) -> Result<Self>
    where
        Row: Clone + 'a,
    {
        let storage = observations.into_iter().filter(|row| Self::is_storage(row)).cloned().collect();
        Self::selected(source, storage, read_complete)
    }

    fn is_storage(row: &Row) -> bool {
        recognizes(row.sample_identity().source)
    }

    fn selected(source: &impl StorageSource, observations: Vec<Row>, read_complete: bool) -> Result<Self> {
        let capture = source.storage_capture()?;
        let sources = capture.sources.iter().filter(|source| recognizes(&source.source)).cloned().collect();
        let read = Self {
            target: capture.target.clone(),
            context: ObservationReadContext::Native { context: Box::new(capture.context) },
            sources,
            observations,
            read_complete,
        };
        read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn recognizes(source: &str) -> bool {
        recognizes(source)
    }

    pub fn is_valid(&self) -> bool {
        let points = self.observations.iter().map(|row| if row.is_valid() { row.storage_row() } else { None });
        is_valid(&self.target, &self.context, &self.sources, points, self.read_complete)
    }

    pub fn source_outcomes(&self) -> Result<Vec<culprit_model::SourceOutcome>> {
        super::report::source_outcomes(
            &self.sources,
            self.observations.iter().map(|row| row.sample_identity().source.as_str()),
            self.read_complete,
        )
    }

    /// Native file rows count towards the census and never become a second allocation.
    pub fn projected_spaces(&self) -> impl Iterator<Item = SpaceUsage> {
        let database = self.target.database();
        self.observations.iter().filter_map(move |row| {
            let point = row.storage_row()?;
            let StorageRow::OperationalSpace(native) = point.row else { return None };
            native.project(point.source, point.key, &database?.database)
        })
    }

    pub fn space(&self, reference: &StoragePointRef) -> Option<&OperationalSpace> {
        if !self.is_valid() {
            return None;
        }
        let point = self
            .observations
            .iter()
            .filter_map(StorageEvidence::storage_row)
            .find(|point| reference.identifies(point.source, point.key))?;
        let StorageRow::OperationalSpace(space) = point.row else { return None };
        Some(space)
    }
}

pub fn recognizes(source: &str) -> bool {
    CAPACITY_SOURCES.contains(&source)
}

#[derive(Clone, Copy)]
pub enum StorageRow<'a> {
    DatabaseFile(&'a MssqlDatabaseFile),
    OperationalSpace(&'a OperationalSpace),
}

pub struct StorageObservationRow<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub row: StorageRow<'a>,
}

impl OperationalSpace {
    pub fn fits_source(&self, source: &impl StorageSource) -> bool {
        StorageRow::OperationalSpace(self).fits_source(source)
    }
}

impl<'a> StorageRow<'a> {
    pub(crate) fn fits_source(self, source: &impl StorageSource) -> bool {
        if let Some((target, observed_from)) = source.opening_storage_window() {
            return self.fits_owner(target, None)
                && ObservationBounds::new(observed_from, self.observed_at()).is_some();
        }
        let Ok(read) = source.storage_capture() else { return false };
        let Some(bounds) = ObservationBounds::new(&read.context.observed_from, &read.context.observed_until) else {
            return false;
        };
        self.fits_window(read.target, Some(&read.context), Some(&bounds))
    }

    fn fits_window(
        self,
        target: &CollectionTarget,
        native: Option<&NativeReadContext>,
        bounds: Option<&ObservationBounds>,
    ) -> bool {
        self.fits_owner(target, native) && bounds.is_none_or(|window| window.contains(self.observed_at()))
    }

    pub fn observed_at(self) -> &'a str {
        match self {
            Self::DatabaseFile(file) => &file.observed_at,
            Self::OperationalSpace(space) => &space.observed_at,
        }
    }

    /// The acquisition-time page has no closing clock. The instance log cannot be
    /// accepted from it until a native read establishes the original shared owner.
    fn fits_owner(self, target: &CollectionTarget, native: Option<&NativeReadContext>) -> bool {
        match self {
            Self::DatabaseFile(file) => file.fits_target(target),
            Self::OperationalSpace(space) => {
                target.engine() == crate::ID
                    && space
                        .database
                        .as_deref()
                        .is_none_or(|name| target.database().is_some_and(|db| db.database == name))
                    && (space.population != StoragePopulation::SharedTempdbTransactionLog
                        || space.has_shared_tempdb_log_owner(native))
            }
        }
    }
}

pub fn is_valid<'a>(
    target: &CollectionTarget,
    context: &ObservationReadContext,
    sources: &[StateSourceCoverage],
    observations: impl ExactSizeIterator<Item = Option<StorageObservationRow<'a>>>,
    read_complete: bool,
) -> bool {
    if target.engine() != crate::ID
        || !target.is_valid()
        || !context.is_valid()
        || sources.is_empty()
        || sources.len() > CAPACITY_SOURCES.len()
        || observations.len() > MAX_STORAGE_RETAINED_ROWS
        || context.native().is_some_and(|native| native.target != *target)
    {
        return false;
    }
    let mut counts = BTreeMap::new();
    for source in sources {
        if !recognizes(&source.source) || !source.is_valid() || counts.insert(source.source.as_str(), 0u32).is_some() {
            return false;
        }
    }
    // A collector clock cannot bound a native observation. Only a native clock can.
    let native = context.native();
    let bounds = match native {
        None => None,
        Some(read) => {
            let Some(bounds) = ObservationBounds::new(&read.observed_from, &read.observed_until) else {
                return false;
            };
            Some(bounds)
        }
    };
    let mut keys = BTreeSet::new();
    for observation in observations {
        let Some(point) = observation else { return false };
        let Some(count) = counts.get_mut(point.source) else { return false };
        if !keys.insert((point.source, point.key)) || !point.row.fits_window(target, native, bounds.as_ref()) {
            return false;
        }
        *count += 1;
    }
    sources.iter().all(|source| {
        let count = counts[source.source.as_str()];
        count <= source.records
            && (!read_complete || count == source.records)
            && (count == 0 || matches!(source.state, SourceState::Collected | SourceState::Partial))
    })
}
